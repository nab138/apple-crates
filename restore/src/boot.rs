//! The boot chain from DFU mode to the restore OS, as idevicerestore drives it for image4 devices:
//! iBSS over DFU, iBEC from iBSS, then from iBEC the restore ramdisk, device tree, SEP firmware
//! and kernel cache, and `bootx`.

use crate::dfu::{self, DFUError};
use crate::ticket::{TicketError, ap_ticket};
use crate::tree::{RestoreTree, TreeError};
use idevice::IdeviceError;
use idevice::services::restore::img4::{restore_fourcc_override, stitch_component};
use idevice::services::restore::ipsw::{component_path, components_loaded_by_iboot};
use idevice::services::restore::recovery::{RecoveryFuture, USB_TIMEOUT_MS};
use idevice::services::restore::{
    ControlSetup, DeviceInfo, Mode, RecoveryDevice, RecoveryTransport,
};
use plist::Dictionary;
use std::future::Future;
use std::time::Duration;

/// The boot-args idevicerestore gives the restore kernel of an iOS device.
pub const RESTORE_BOOT_ARGS: &str = "rd=md0 nand-enable-reformat=1 -progress";
/// How long idevicerestore lets the device take, after `bootx`, to leave recovery mode (30 s) and
/// show up in restore mode (300 s). The caller waits for that, since restore mode is not USB DFU.
pub const RESTORE_MODE_TIMEOUT: Duration = Duration::from_secs(330);

/// iBSS and iBEC each get 10 s to disconnect and 10 s to reconnect.
const STAGE_TIMEOUT: Duration = Duration::from_secs(20);
/// From recovery mode, idevicerestore gives iBEC 60 s to disconnect and 60 s to reconnect.
const RECOVERY_IBEC_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, thiserror::Error)]
pub enum BootError {
    #[error("The device is neither in DFU nor in recovery mode ({0:?})")]
    NotDFUOrRecovery(Option<Mode>),
    #[error("The device does not boot image4 firmware")]
    NotImage4,
    #[error("The device could not be opened: {0}")]
    Open(IdeviceError),
    #[error("The restore tree could not be read: {0}")]
    Tree(#[from] TreeError),
    #[error("{component} could not be personalised: {source}")]
    Personalisation {
        component: String,
        source: IdeviceError,
    },
    #[error("The device's boot ROM refused to be told about iBSS: {0}")]
    Hook(IdeviceError),
    #[error("{component} could not be sent over DFU: {source}")]
    DFU { component: String, source: DFUError },
    #[error("{component} could not be sent: {source}")]
    Upload {
        component: String,
        source: IdeviceError,
    },
    #[error("The device did not take the command `{command}`: {source}")]
    Command {
        command: String,
        source: IdeviceError,
    },
    #[error("The device did not come back after {after}: {source}")]
    Reconnect {
        after: &'static str,
        source: IdeviceError,
    },
    #[error("The device came back after {after} in an unexpected mode ({mode:?})")]
    UnexpectedMode {
        after: &'static str,
        mode: Option<Mode>,
    },
    #[error("Another device came back (ECID {found:?} instead of {expected:?})")]
    OtherDevice {
        expected: Option<u64>,
        found: Option<u64>,
    },
    #[error("The restore could not be signed for the device's new nonce: {0}")]
    Ticket(#[from] TicketError),
}

/// A step of the boot chain, told to [`Hooks::progress`] as it starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootStage {
    SendingIBSS,
    WaitingForIBSS,
    /// The device showed another nonce after iBSS, so the restore is signed again.
    SigningRestore,
    SendingIBEC,
    WaitingForRecovery,
    /// One of the restore OS's components (by its manifest name) is being uploaded.
    SendingComponent(String),
    BootingRestoreOS,
}

/// The caller's view of the USB bus: the device each time it re-enumerates.
pub trait NextDevice: Send {
    /// The device once it has left and come back, waiting at most `timeout`.
    fn wait(
        &mut self,
        timeout: Duration,
    ) -> impl Future<Output = Result<Box<dyn RecoveryTransport>, IdeviceError>> + Send;
}

/// Run on the DFU device with the personalised iBSS, just before it is uploaded.
pub trait BeforeIBSS: Send {
    fn before_ibss<'lt>(
        &'lt mut self,
        transport: &'lt mut dyn RecoveryTransport,
        ibss: &'lt [u8],
    ) -> RecoveryFuture<'lt, ()>;
}

pub struct Hooks<'lt> {
    /// Runs on the DFU device just before iBSS is uploaded, for boot ROMs that need telling about
    /// it. Physical devices need nothing.
    pub before_ibss: Option<&'lt mut dyn BeforeIBSS>,
    /// Told each stage as it starts.
    pub progress: &'lt (dyn Fn(BootStage) + Send + Sync),
}

#[derive(Debug, Clone)]
pub struct BootOptions {
    /// Appended to [`RESTORE_BOOT_ARGS`] for the caller's own boot-args.
    pub extra_boot_args: Option<String>,
    /// Multiplies every wait for the device: 1 for hardware, more for emulated devices.
    pub timeout_scale: u32,
}

impl Default for BootOptions {
    fn default() -> Self {
        BootOptions {
            extra_boot_args: None,
            timeout_scale: 1,
        }
    }
}

impl BootOptions {
    pub fn boot_args(&self) -> String {
        match self.extra_boot_args.as_deref() {
            None | Some("") => RESTORE_BOOT_ARGS.to_string(),
            Some(extra) => format!("{RESTORE_BOOT_ARGS} {extra}"),
        }
    }

    pub fn scaled(&self, timeout: Duration) -> Duration {
        timeout * self.timeout_scale.max(1)
    }
}

/// Takes a device in DFU (or recovery) mode to `bootx` of the restore OS. `ticket` is the AP
/// ticket for `identity` and the device's current nonce; the caller then waits for restore mode.
pub async fn boot_restore_os(
    tree: &RestoreTree,
    identity: &Dictionary,
    ticket: &[u8],
    first: Box<dyn RecoveryTransport>,
    devices: &mut impl NextDevice,
    hooks: &mut Hooks<'_>,
    options: &BootOptions,
) -> Result<(), BootError> {
    let mut ticket = ticket.to_vec();
    let device = open_device(first).await?;
    let first_info = device.info().clone();
    if !first_info.is_image4_supported() {
        return Err(BootError::NotImage4);
    }

    // dfu_enter_recovery; a device already in recovery mode takes recovery_send_ibec's path.
    let recovery = match device {
        Device::DFU(mut device) => {
            (hooks.progress)(BootStage::SendingIBSS);
            let ibss = personalise(tree, identity, &ticket, "iBSS").await?;
            if let Some(hook) = hooks.before_ibss.as_deref_mut() {
                hook.before_ibss(&mut *device.transport, &ibss)
                    .await
                    .map_err(BootError::Hook)?;
            }
            send_dfu(&mut device, "iBSS", &ibss).await?;
            drop(device);

            (hooks.progress)(BootStage::WaitingForIBSS);
            let device = reconnect(devices, options.scaled(STAGE_TIMEOUT), "iBSS").await?;
            check_same_device(&first_info, device.info())?;
            // Welcome iOS 5: idevicerestore signs again if iBSS shows another nonce.
            if let Some(nonce) = &device.info().ap_nonce
                && first_info.ap_nonce.as_ref() != Some(nonce)
            {
                (hooks.progress)(BootStage::SigningRestore);
                ticket = ap_ticket(identity, device.info()).await?;
            }

            (hooks.progress)(BootStage::SendingIBEC);
            let ibec = personalise(tree, identity, &ticket, "iBEC").await?;
            match device {
                Device::DFU(mut device) => send_dfu(&mut device, "iBEC", &ibec).await?,
                Device::Recovery(mut device) => {
                    upload(&mut device, "iBEC", &ibec).await?;
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    start_ibec(&mut device, identity).await;
                }
            }
            (hooks.progress)(BootStage::WaitingForRecovery);
            reconnect(devices, options.scaled(STAGE_TIMEOUT), "iBEC").await?
        }
        Device::Recovery(mut device) => {
            (hooks.progress)(BootStage::SendingIBEC);
            let ibec = personalise(tree, identity, &ticket, "iBEC").await?;
            upload(&mut device, "iBEC", &ibec).await?;
            start_ibec(&mut device, identity).await;
            (hooks.progress)(BootStage::WaitingForRecovery);
            reconnect(devices, options.scaled(RECOVERY_IBEC_TIMEOUT), "iBEC").await?
        }
    };
    let mut recovery = match recovery {
        Device::Recovery(device) => device,
        Device::DFU(_) => {
            return Err(BootError::UnexpectedMode {
                after: "iBEC",
                mode: Some(Mode::Dfu),
            });
        }
    };
    check_same_device(&first_info, recovery.info())?;

    enter_restore(
        &mut recovery,
        tree,
        identity,
        &ticket,
        hooks.progress,
        options,
    )
    .await
}

/// recovery_enter_restore, for image4 devices (which take no separate ticket upload).
async fn enter_restore(
    device: &mut RecoveryDevice,
    tree: &RestoreTree,
    identity: &Dictionary,
    ticket: &[u8],
    progress: &(dyn Fn(BootStage) + Send + Sync),
    options: &BootOptions,
) -> Result<(), BootError> {
    for name in ["build-version", "build-style"] {
        let value = getenv(device, name).await;
        log::info!("iBoot {name}={}", value.as_deref().unwrap_or("(unknown)"));
    }
    let boot_stage = getenv(device, "boot-stage").await;
    if let Some(stage) = boot_stage.as_deref()
        && stage != "2"
    {
        log::warn!("iBoot should be at boot stage 2, not {stage}; continuing anyway");
    }
    let radio_error = getenv(device, "radio-error").await;
    if let Some(error) = radio_error.as_deref().filter(|error| *error != "0") {
        let description = getenv(device, "radio-error-string").await;
        log::warn!("radio-error={error} {}", description.unwrap_or_default());
    }

    command(device, "setenv auto-boot false").await?;
    command(device, "saveenv").await?;

    if component_path(identity, "RestoreLogo").is_ok() {
        send_component(device, tree, identity, ticket, progress, "RestoreLogo").await?;
        command(device, "setpicture 4").await?;
        command(device, "bgcolor 0 0 0").await?;
    }

    for component in components_loaded_by_iboot(identity) {
        send_component(device, tree, identity, ticket, progress, &component).await?;
        command(device, "firmware").await?;
    }

    let ramdisk_size = getenv(device, "ramdisk-size").await;
    log::info!(
        "ramdisk-size={}",
        ramdisk_size.as_deref().unwrap_or("(unknown)")
    );
    send_component(device, tree, identity, ticket, progress, "RestoreRamDisk").await?;
    // idevicerestore issues this before `ramdisk`; its value is unused. Like the other getenvs
    // it is no reason to stop: a device that will not answer (an emulated iBoot stalls the
    // command when the variable is unset) must not fail the restore.
    if let Err(error) = command(device, "getenv ramdisk-delay").await {
        log::debug!("getenv ramdisk-delay was not acknowledged: {error}");
    }
    command(device, "ramdisk").await?;
    tokio::time::sleep(Duration::from_secs(2)).await;

    send_component(
        device,
        tree,
        identity,
        ticket,
        progress,
        "RestoreDeviceTree",
    )
    .await?;
    command(device, "devicetree").await?;

    if component_path(identity, "RestoreSEP").is_ok() {
        send_component(device, tree, identity, ticket, progress, "RestoreSEP").await?;
        command(device, "rsepfirmware").await?;
    }

    send_component(
        device,
        tree,
        identity,
        ticket,
        progress,
        "RestoreKernelCache",
    )
    .await?;
    if let Err(error) = device.finish_transfer().await {
        log::debug!("The transfer after the kernel cache was not acknowledged: {error}");
    }
    command(device, &format!("setenv boot-args {}", options.boot_args())).await?;
    progress(BootStage::BootingRestoreOS);
    // The device leaves for the restore kernel, so like libirecovery I don't hold it to an answer.
    if let Err(error) = device.send_command_with_request("bootx", 1).await {
        log::debug!("bootx was not acknowledged: {error}");
    }
    Ok(())
}

enum Device {
    DFU(DFUDevice),
    Recovery(RecoveryDevice),
}

impl Device {
    fn info(&self) -> &DeviceInfo {
        match self {
            Device::DFU(device) => &device.info,
            Device::Recovery(device) => device.info(),
        }
    }
}

/// A device in DFU mode, kept as its bare transport: the DFU upload and a boot-ROM hook drive it
/// directly, which `RecoveryDevice` doesn't allow.
struct DFUDevice {
    transport: Box<dyn RecoveryTransport>,
    info: DeviceInfo,
}

async fn open_device(transport: Box<dyn RecoveryTransport>) -> Result<Device, BootError> {
    match Mode::from_product_id(transport.product_id()) {
        Some(Mode::Dfu) => Ok(Device::DFU(open_dfu(transport).await?)),
        Some(mode) if mode.is_recovery() => Ok(Device::Recovery(
            RecoveryDevice::new(transport)
                .await
                .map_err(BootError::Open)?,
        )),
        mode => Err(BootError::NotDFUOrRecovery(mode)),
    }
}

/// libirecovery's irecv_open for DFU mode: configuration 1, interface 0.
async fn open_dfu(mut transport: Box<dyn RecoveryTransport>) -> Result<DFUDevice, BootError> {
    let serial = transport.serial_number().await.map_err(BootError::Open)?;
    let mut info = DeviceInfo::parse(&serial);
    transport
        .set_configuration(1)
        .await
        .map_err(BootError::Open)?;
    transport
        .claim_interface(0, 0)
        .await
        .map_err(BootError::Open)?;
    // Newer ROMs put their nonces in string descriptor 1 rather than the serial number.
    if info.ap_nonce.is_none() || info.sep_nonce.is_none() {
        let descriptor = ControlSetup::new(0x80, 0x06, 0x0301, 0x0409);
        match transport.control_in(descriptor, 255, USB_TIMEOUT_MS).await {
            Ok(data) => {
                let nonces = DeviceInfo::parse(&string_descriptor(&data));
                info.ap_nonce = info.ap_nonce.or(nonces.ap_nonce);
                info.sep_nonce = info.sep_nonce.or(nonces.sep_nonce);
            }
            Err(error) => log::debug!("The DFU device has no string descriptor 1: {error}"),
        }
    }
    Ok(DFUDevice { transport, info })
}

fn string_descriptor(data: &[u8]) -> String {
    match data {
        [length, 0x03, units @ ..] => {
            let end = (*length as usize).saturating_sub(2).min(units.len());
            let units: Vec<u16> = units[..end]
                .chunks_exact(2)
                .map(|unit| u16::from_le_bytes([unit[0], unit[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        _ => String::new(),
    }
}

async fn reconnect(
    devices: &mut impl NextDevice,
    timeout: Duration,
    after: &'static str,
) -> Result<Device, BootError> {
    let transport = devices
        .wait(timeout)
        .await
        .map_err(|source| BootError::Reconnect { after, source })?;
    match open_device(transport).await {
        Err(BootError::NotDFUOrRecovery(mode)) => Err(BootError::UnexpectedMode { after, mode }),
        result => result,
    }
}

fn check_same_device(first: &DeviceInfo, next: &DeviceInfo) -> Result<(), BootError> {
    match (first.ecid, next.ecid) {
        (Some(expected), Some(found)) if expected != found => Err(BootError::OtherDevice {
            expected: Some(expected),
            found: Some(found),
        }),
        _ => Ok(()),
    }
}

/// personalize_component for image4: the IM4P wrapped with the ticket, retagged for restore.
async fn personalise(
    tree: &RestoreTree,
    identity: &Dictionary,
    ticket: &[u8],
    component: &str,
) -> Result<Vec<u8>, BootError> {
    let im4p = tree.read_component(identity, component).await?;
    // TODO: idevicerestore also adds an IM4R from the TSS response's `<component>-TBM` entry and
    // a nonce slot when RequiresNonceSlot is set; neither applies to the iPhone boot chain.
    stitch_component(&im4p, ticket, restore_fourcc_override(component), &[]).map_err(|source| {
        BootError::Personalisation {
            component: component.to_string(),
            source,
        }
    })
}

async fn send_dfu(device: &mut DFUDevice, component: &str, image: &[u8]) -> Result<(), BootError> {
    dfu::send_image(&mut *device.transport, image)
        .await
        .map_err(|source| BootError::DFU {
            component: component.to_string(),
            source,
        })
}

async fn upload(
    device: &mut RecoveryDevice,
    component: &str,
    image: &[u8],
) -> Result<(), BootError> {
    device
        .send_buffer(image)
        .await
        .map_err(|source| BootError::Upload {
            component: component.to_string(),
            source,
        })
}

/// recovery_send_component: read, personalise and upload over bulk.
async fn send_component(
    device: &mut RecoveryDevice,
    tree: &RestoreTree,
    identity: &Dictionary,
    ticket: &[u8],
    progress: &(dyn Fn(BootStage) + Send + Sync),
    component: &str,
) -> Result<(), BootError> {
    progress(BootStage::SendingComponent(component.to_string()));
    let image = personalise(tree, identity, ticket, component).await?;
    upload(device, component, &image).await
}

/// `go` (bRequest 1) runs the uploaded iBEC. Builds before iOS 14 also wanted the DFU-style
/// zero-length transfer after it.
async fn start_ibec(device: &mut RecoveryDevice, identity: &Dictionary) {
    // The device leaves for iBEC, so like libirecovery I don't hold it to an answer.
    if let Err(error) = device.send_command_with_request("go", 1).await {
        log::debug!("go was not acknowledged: {error}");
    }
    if build_major(identity).is_some_and(|major| major < 20)
        && let Err(error) = device.finish_transfer().await
    {
        log::debug!("The transfer after go was not acknowledged: {error}");
    }
}

/// The major of the build number ("23" of "23G90"), as idevicerestore's build_major.
fn build_major(identity: &Dictionary) -> Option<u64> {
    let build = identity
        .get("Info")
        .and_then(plist::Value::as_dictionary)
        .and_then(|info| info.get("BuildNumber"))
        .and_then(plist::Value::as_string)?;
    let digits: String = build.chars().take_while(char::is_ascii_digit).collect();
    digits.parse().ok()
}

async fn command(device: &mut RecoveryDevice, command: &str) -> Result<(), BootError> {
    device
        .send_command(command)
        .await
        .map_err(|source| BootError::Command {
            command: command.to_string(),
            source,
        })
}

/// irecv_getenv, whose answer only goes to the log: failures are no reason to stop.
async fn getenv(device: &mut RecoveryDevice, name: &str) -> Option<String> {
    match device.getenv(name).await {
        Ok(value) => {
            let end = value
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(value.len());
            Some(String::from_utf8_lossy(&value[..end]).to_string())
                .filter(|value| !value.is_empty())
        }
        Err(error) => {
            log::debug!("getenv {name} failed: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests;
