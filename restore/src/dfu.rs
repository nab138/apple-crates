//! Uploading an image to a device in DFU mode, as libirecovery's `irecv_send_buffer` does with
//! `IRECV_SEND_OPT_DFU_NOTIFY_FINISH`: chunked DNLOAD control transfers, a status poll after each,
//! a salted CRC-32 trailing the last packet, then a zero-length DNLOAD and a USB reset.
//!
//! idevice has its own DFU upload, but its CRC differs from libirecovery's and it only polls the
//! status once at the end, so the boot chain uses this one.

use idevice::IdeviceError;
use idevice::services::restore::recovery::USB_TIMEOUT_MS;
use idevice::services::restore::{ControlSetup, RecoveryTransport};
use std::time::Duration;

/// DNLOAD packet size in DFU and WTF modes.
pub const DFU_PACKET_SIZE: usize = 0x800;
/// The suffix libirecovery folds into the CRC and sends before it.
pub const DFU_SUFFIX: [u8; 12] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xAC, 0x05, 0x00, 0x01, 0x55, 0x46, 0x44, 0x10,
];

const DFU_DNLOAD: ControlSetup = ControlSetup::new(0x21, 1, 0, 0);
const DFU_GETSTATUS: ControlSetup = ControlSetup::new(0xA1, 3, 0, 0);
const DFU_CLRSTATUS: ControlSetup = ControlSetup::new(0x21, 4, 0, 0);
const DFU_GETSTATE: ControlSetup = ControlSetup::new(0xA1, 5, 0, 0);
const DFU_ABORT: ControlSetup = ControlSetup::new(0x21, 6, 0, 0);

const STATE_IDLE: u8 = 2;
const STATE_ERROR: u8 = 10;
/// `bState` after a packet has been taken: dfuDNLOAD-IDLE.
const STATUS_DOWNLOAD_IDLE: u8 = 5;
const STATUS_RETRIES: u32 = 20;

#[derive(Debug, thiserror::Error)]
pub enum DFUError {
    #[error("There is nothing to upload")]
    Empty,
    #[error("The image is too large for a DFU upload ({0} bytes)")]
    TooLarge(usize),
    #[error("The device was in a DFU error state, which has been cleared")]
    ErrorState,
    #[error("The device was not idle in DFU (state {0}), the transfer has been aborted")]
    NotIdle(u8),
    #[error("The device took {sent} of {expected} bytes of a DFU packet")]
    ShortWrite { sent: usize, expected: usize },
    #[error("The device did not take DFU packet {packet} (status {status})")]
    Refused { packet: u16, status: u8 },
    #[error("The device's DFU state reply was malformed")]
    MalformedStatus,
    #[error("The USB transfer failed: {0}")]
    USB(#[from] IdeviceError),
}

/// Uploads `image` to a device in DFU mode, then resets it: it re-enumerates running the image.
pub async fn send_image(
    transport: &mut dyn RecoveryTransport,
    image: &[u8],
) -> Result<(), DFUError> {
    if image.is_empty() {
        return Err(DFUError::Empty);
    }
    let packets: Vec<&[u8]> = image.chunks(DFU_PACKET_SIZE).collect();
    let packet_count = u16::try_from(packets.len()).map_err(|_| DFUError::TooLarge(image.len()))?;

    check_idle(transport).await?;

    let mut crc = 0xFFFF_FFFF;
    for (index, packet) in (0..packet_count).zip(packets) {
        crc = crc32_update(crc, packet);
        if index + 1 == packet_count {
            crc = crc32_update(crc, &DFU_SUFFIX);
            let mut trailer = DFU_SUFFIX.to_vec();
            trailer.extend_from_slice(&crc.to_le_bytes());
            // When the trailer doesn't fit, libirecovery sends the data and the trailer as two
            // packets with the same index, and polls the status only after both.
            let last = if packet.len() + trailer.len() > DFU_PACKET_SIZE {
                download(transport, index, packet).await?;
                trailer
            } else {
                [packet, &trailer].concat()
            };
            download(transport, index, &last).await?;
        } else {
            download(transport, index, packet).await?;
        }
        wait_until_taken(transport, index).await?;
    }

    // The zero-length DNLOAD tells the ROM the image is complete. libirecovery ignores its result,
    // and the ROM may well stall it.
    let finish = ControlSetup::new(0x21, 1, packet_count, 0);
    if let Err(error) = transport.control_out(finish, &[], USB_TIMEOUT_MS).await {
        log::debug!("The final DFU DNLOAD failed, as it may: {error}");
    }
    for _ in 0..2 {
        status(transport).await?;
    }
    // The device leaves for the image now, and the reset may fail for that reason alone.
    if let Err(error) = transport.reset().await {
        log::debug!("The DFU reset failed, as it may: {error}");
    }
    Ok(())
}

async fn check_idle(transport: &mut dyn RecoveryTransport) -> Result<(), DFUError> {
    let state: Vec<u8> = transport
        .control_in(DFU_GETSTATE, 1, USB_TIMEOUT_MS)
        .await?;
    match state.as_slice() {
        [STATE_IDLE] => Ok(()),
        [STATE_ERROR] => {
            transport
                .control_out(DFU_CLRSTATUS, &[], USB_TIMEOUT_MS)
                .await?;
            Err(DFUError::ErrorState)
        }
        [state] => {
            transport
                .control_out(DFU_ABORT, &[], USB_TIMEOUT_MS)
                .await?;
            Err(DFUError::NotIdle(*state))
        }
        _ => Err(DFUError::MalformedStatus),
    }
}

async fn download(
    transport: &mut dyn RecoveryTransport,
    index: u16,
    data: &[u8],
) -> Result<(), DFUError> {
    let setup = ControlSetup {
        value: index,
        ..DFU_DNLOAD
    };
    let sent = transport.control_out(setup, data, USB_TIMEOUT_MS).await?;
    if sent == data.len() {
        Ok(())
    } else {
        Err(DFUError::ShortWrite {
            sent,
            expected: data.len(),
        })
    }
}

/// Polls until the device has taken a packet, for 20 seconds as libirecovery does.
async fn wait_until_taken(
    transport: &mut dyn RecoveryTransport,
    packet: u16,
) -> Result<(), DFUError> {
    let mut last = status(transport).await?;
    let mut retries = 0;
    while last != STATUS_DOWNLOAD_IDLE && retries < STATUS_RETRIES {
        // libirecovery ignores failures while retrying.
        last = status(transport).await.unwrap_or(0);
        if last != STATUS_DOWNLOAD_IDLE {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        retries += 1;
    }
    if last == STATUS_DOWNLOAD_IDLE {
        Ok(())
    } else {
        Err(DFUError::Refused {
            packet,
            status: last,
        })
    }
}

/// `GETSTATUS`, returning `bState`.
async fn status(transport: &mut dyn RecoveryTransport) -> Result<u8, DFUError> {
    let reply: Vec<u8> = transport
        .control_in(DFU_GETSTATUS, 6, USB_TIMEOUT_MS)
        .await?;
    match reply.as_slice() {
        [_, _, _, _, state, _] => Ok(*state),
        _ => Err(DFUError::MalformedStatus),
    }
}

/// libirecovery's `crc32_step`: the reflected CRC-32 register, with neither the initial nor the
/// final inversion applied here (it starts at `0xFFFFFFFF` and is sent as is). crc32fast works on
/// finished (inverted) values, so I invert on the way in and out.
pub fn crc32_update(crc: u32, data: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(!crc);
    hasher.update(data);
    !hasher.finalize()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{Event, FakeDevice};
    use idevice::services::restore::Mode;

    #[test]
    fn the_crc_is_the_uninverted_crc32() {
        // zlib's CRC-32 of "123456789" is 0xCBF43926; libirecovery sends its complement.
        assert_eq!(crc32_update(0xFFFF_FFFF, b"123456789"), !0xCBF4_3926);
    }

    #[test]
    fn the_crc_matches_the_bitwise_register() {
        fn bitwise(mut crc: u32, data: &[u8]) -> u32 {
            for byte in data {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    crc = if crc & 1 != 0 {
                        (crc >> 1) ^ 0xEDB8_8320
                    } else {
                        crc >> 1
                    };
                }
            }
            crc
        }
        let data: Vec<u8> = (0..5000u32).map(|index| (index * 31 % 251) as u8).collect();
        assert_eq!(
            crc32_update(0x1234_5678, &data),
            bitwise(0x1234_5678, &data)
        );
        let (head, tail) = data.split_at(1234);
        assert_eq!(
            crc32_update(crc32_update(0xFFFF_FFFF, head), tail),
            bitwise(0xFFFF_FFFF, &data)
        );
    }

    fn uploads(events: &[Event]) -> Vec<(u16, Vec<u8>)> {
        events
            .iter()
            .filter_map(|event| match event {
                Event::ControlOut(setup, data)
                    if setup.request_type == 0x21 && setup.request == 1 =>
                {
                    Some((setup.value, data.clone()))
                }
                _ => None,
            })
            .collect()
    }

    #[tokio::test(start_paused = true)]
    async fn the_last_packet_carries_the_suffix_and_crc_then_the_device_is_reset() {
        let image: Vec<u8> = (0..DFU_PACKET_SIZE + 100).map(|i| i as u8).collect();
        let mut device = FakeDevice::new(Mode::Dfu, "CPID:FE01 BDID:90 ECID:1 IBFL:3C");
        send_image(&mut device, &image).await.unwrap();

        let events = device.log.lock().unwrap().clone();
        let mut expected_crc = crc32_update(0xFFFF_FFFF, &image);
        expected_crc = crc32_update(expected_crc, &DFU_SUFFIX);
        let mut last = image[DFU_PACKET_SIZE..].to_vec();
        last.extend_from_slice(&DFU_SUFFIX);
        last.extend_from_slice(&expected_crc.to_le_bytes());
        assert_eq!(
            uploads(&events),
            vec![
                (0, image[..DFU_PACKET_SIZE].to_vec()),
                (1, last),
                (2, Vec::new())
            ]
        );
        // GETSTATE first, a GETSTATUS after each packet, two after the final DNLOAD, then reset.
        assert!(matches!(events[0], Event::ControlIn(setup) if setup.request == 5));
        assert!(matches!(events[2], Event::ControlIn(setup) if setup.request == 3));
        assert!(matches!(events[4], Event::ControlIn(setup) if setup.request == 3));
        assert!(matches!(events[6], Event::ControlIn(setup) if setup.request == 3));
        assert!(matches!(events[7], Event::ControlIn(setup) if setup.request == 3));
        assert!(matches!(events[8], Event::Reset));
        assert_eq!(events.len(), 9);
    }

    #[tokio::test(start_paused = true)]
    async fn a_trailer_that_does_not_fit_goes_in_its_own_packet_with_the_same_index() {
        let image = vec![7u8; DFU_PACKET_SIZE - 4];
        let mut device = FakeDevice::new(Mode::Dfu, "CPID:FE01 BDID:90 ECID:1 IBFL:3C");
        send_image(&mut device, &image).await.unwrap();

        let sent = uploads(&device.log.lock().unwrap());
        assert_eq!(sent.len(), 3);
        assert_eq!(sent[0], (0, image));
        assert_eq!(sent[1].0, 0);
        assert_eq!(sent[1].1.len(), 16);
        assert_eq!(&sent[1].1[..12], &DFU_SUFFIX);
        assert_eq!(sent[2], (1, Vec::new()));
    }

    #[tokio::test(start_paused = true)]
    async fn a_device_that_is_not_idle_is_aborted() {
        let mut device = FakeDevice::new(Mode::Dfu, "CPID:FE01 BDID:90 ECID:1 IBFL:3C");
        device.dfu_state = 4;
        assert!(matches!(
            send_image(&mut device, b"iBSS").await,
            Err(DFUError::NotIdle(4))
        ));
        let events = device.log.lock().unwrap().clone();
        assert!(matches!(events.last(), Some(Event::ControlOut(setup, _)) if setup.request == 6));
    }
}
