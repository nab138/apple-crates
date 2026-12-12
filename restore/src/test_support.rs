//! A recorded USB device for the DFU and boot-chain tests.

use idevice::IdeviceError;
use idevice::services::restore::recovery::RecoveryFuture;
use idevice::services::restore::{ControlSetup, Mode, RecoveryTransport};
use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Debug, Clone)]
pub enum Event {
    ControlOut(ControlSetup, Vec<u8>),
    ControlIn(ControlSetup),
    BulkOut(u8, Vec<u8>),
    SetConfiguration(u8),
    ClaimInterface(u8, u8),
    Reset,
    Wait(Duration),
    Hook(Vec<u8>),
}

pub type Log = Arc<Mutex<Vec<Event>>>;

#[derive(Debug)]
pub struct FakeDevice {
    pub mode: Mode,
    pub serial: String,
    pub dfu_state: u8,
    pub env: HashMap<String, String>,
    pub log: Log,
    last_getenv: Option<String>,
}

impl FakeDevice {
    pub fn new(mode: Mode, serial: &str) -> Self {
        FakeDevice::with_log(mode, serial, Log::default())
    }

    pub fn with_log(mode: Mode, serial: &str, log: Log) -> Self {
        FakeDevice {
            mode,
            serial: serial.to_string(),
            dfu_state: 2,
            env: HashMap::new(),
            log,
            last_getenv: None,
        }
    }

    fn record(&self, event: Event) {
        self.log.lock().unwrap().push(event);
    }
}

impl RecoveryTransport for FakeDevice {
    fn control_out<'lt>(
        &'lt mut self,
        setup: ControlSetup,
        data: &'lt [u8],
        _timeout_ms: u32,
    ) -> RecoveryFuture<'lt, usize> {
        if setup.request_type == 0x40 {
            let command = String::from_utf8_lossy(data.strip_suffix(&[0]).unwrap_or(data));
            self.last_getenv = command.strip_prefix("getenv ").map(String::from);
        }
        self.record(Event::ControlOut(setup, data.to_vec()));
        Box::pin(async move { Ok(data.len()) })
    }

    fn control_in<'lt>(
        &'lt mut self,
        setup: ControlSetup,
        _length: u16,
        _timeout_ms: u32,
    ) -> RecoveryFuture<'lt, Vec<u8>> {
        self.record(Event::ControlIn(setup));
        let reply = match (setup.request_type, setup.request) {
            (0xA1, 5) => Ok(vec![self.dfu_state]),
            (0xA1, 3) => Ok(vec![0, 0, 0, 0, 5, 0]),
            (0xC0, 0) => {
                let value = self
                    .last_getenv
                    .take()
                    .and_then(|name| self.env.get(&name).cloned())
                    .unwrap_or_default();
                Ok([value.as_bytes(), &[0]].concat())
            }
            _ => Err(IdeviceError::UnexpectedResponse(
                "the fake device has no answer".into(),
            )),
        };
        Box::pin(async move { reply })
    }

    fn bulk_out<'lt>(
        &'lt mut self,
        endpoint: u8,
        data: &'lt [u8],
        _timeout_ms: u32,
    ) -> RecoveryFuture<'lt, usize> {
        self.record(Event::BulkOut(endpoint, data.to_vec()));
        Box::pin(async move { Ok(data.len()) })
    }

    fn serial_number(&mut self) -> RecoveryFuture<'_, String> {
        let serial = self.serial.clone();
        Box::pin(async move { Ok(serial) })
    }

    fn product_id(&self) -> u16 {
        self.mode.product_id()
    }

    fn set_configuration(&mut self, configuration: u8) -> RecoveryFuture<'_, ()> {
        self.record(Event::SetConfiguration(configuration));
        Box::pin(async move { Ok(()) })
    }

    fn claim_interface(&mut self, interface: u8, alt_setting: u8) -> RecoveryFuture<'_, ()> {
        self.record(Event::ClaimInterface(interface, alt_setting));
        Box::pin(async move { Ok(()) })
    }

    fn reset(&mut self) -> RecoveryFuture<'_, ()> {
        self.record(Event::Reset);
        Box::pin(async move { Ok(()) })
    }
}

/// The devices that come back, in order, each wait recorded in the shared log.
pub struct FakeBus {
    pub devices: VecDeque<FakeDevice>,
    pub log: Log,
}

impl crate::NextDevice for FakeBus {
    async fn wait(
        &mut self,
        timeout: Duration,
    ) -> Result<Box<dyn RecoveryTransport>, IdeviceError> {
        self.log.lock().unwrap().push(Event::Wait(timeout));
        match self.devices.pop_front() {
            Some(device) => Ok(Box::new(device)),
            None => Err(IdeviceError::Socket(std::io::ErrorKind::TimedOut.into())),
        }
    }
}
