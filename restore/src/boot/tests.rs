use super::*;
use crate::test_support::{Event, FakeBus, FakeDevice, Log};
use plist::Value;
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

const TICKET: &[u8] = b"IM4M ticket";
const SERIAL: &str = "CPID:FE01 BDID:90 ECID:20A1D37BF7C690A3 IBFL:3C NONC:0011 SNON:2233";

/// The components of the vresearch101 identity, with the tags their IM4Ps carry.
const COMPONENTS: &[(&str, &str, &[u8; 4], bool)] = &[
    ("iBSS", "Firmware/dfu/iBSS.im4p", b"ibss", false),
    ("iBEC", "Firmware/dfu/iBEC.im4p", b"ibec", false),
    ("RestoreLogo", "Firmware/logo.im4p", b"logo", false),
    (
        "RestoreTrustCache",
        "Firmware/ramdisk.trustcache",
        b"trst",
        true,
    ),
    ("RestoreRamDisk", "ramdisk.dmg", b"rdsk", false),
    (
        "RestoreDeviceTree",
        "Firmware/DeviceTree.im4p",
        b"dtre",
        false,
    ),
    ("RestoreSEP", "Firmware/sep.im4p", b"sepi", false),
    ("RestoreKernelCache", "kernelcache.release", b"krnl", false),
];

fn der(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        length @ 0..0x80 => out.push(length as u8),
        length => {
            out.extend_from_slice(&[0x82, (length >> 8) as u8, length as u8]);
        }
    }
    out.extend_from_slice(content);
    out
}

fn im4p(tag: &[u8; 4], payload_length: usize) -> Vec<u8> {
    let payload: Vec<u8> = (0..payload_length).map(|i| i as u8).collect();
    der(
        0x30,
        &[
            der(0x16, b"IM4P"),
            der(0x16, tag),
            der(0x16, b"test"),
            der(0x04, &payload),
        ]
        .concat(),
    )
}

fn identity() -> Dictionary {
    let mut manifest = Dictionary::new();
    for (name, path, _, loaded_by_iboot) in COMPONENTS {
        let mut info = Dictionary::new();
        info.insert("Path".into(), (*path).into());
        info.insert("IsLoadedByiBoot".into(), (*loaded_by_iboot).into());
        info.insert("IsLoadedByiBootStage1".into(), false.into());
        let mut component = Dictionary::new();
        component.insert("Info".into(), Value::Dictionary(info));
        manifest.insert((*name).into(), Value::Dictionary(component));
    }
    let mut info = Dictionary::new();
    info.insert("BuildNumber".into(), "23G90".into());
    let mut identity = Dictionary::new();
    identity.insert("ApBoardID".into(), "0x90".into());
    identity.insert("ApChipID".into(), "0xFE01".into());
    identity.insert("Info".into(), Value::Dictionary(info));
    identity.insert("Manifest".into(), Value::Dictionary(manifest));
    identity
}

fn tree(name: &str) -> (PathBuf, RestoreTree) {
    let root = std::env::temp_dir().join(format!("restore-boot-{name}-{}", std::process::id()));
    for (_, path, tag, _) in COMPONENTS {
        let path = root.join(path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        // The iBSS spans two DFU packets.
        std::fs::write(path, im4p(tag, 3000)).unwrap();
    }
    let mut manifest = Dictionary::new();
    manifest.insert(
        "BuildIdentities".into(),
        Value::Array(vec![Value::Dictionary(identity())]),
    );
    plist::to_file_xml(root.join("BuildManifest.plist"), &manifest).unwrap();
    let tree = RestoreTree::open(&root).unwrap();
    (root, tree)
}

struct RecordingHook {
    log: Log,
}

impl BeforeIBSS for RecordingHook {
    fn before_ibss<'lt>(
        &'lt mut self,
        transport: &'lt mut dyn RecoveryTransport,
        ibss: &'lt [u8],
    ) -> RecoveryFuture<'lt, ()> {
        assert_eq!(transport.product_id(), Mode::Dfu.product_id());
        self.log.lock().unwrap().push(Event::Hook(ibss.to_vec()));
        Box::pin(async move { Ok(()) })
    }
}

/// The IM4P tag inside an uploaded IMG4, which tells components apart.
fn tag_of(image: &[u8]) -> String {
    let at = image
        .windows(4)
        .position(|window| window == b"IM4P")
        .expect("the upload is an IMG4");
    String::from_utf8_lossy(&image[at + 6..at + 10]).to_string()
}

/// The log as the steps a reader of idevicerestore would name.
fn timeline(events: &[Event]) -> Vec<String> {
    let mut steps = Vec::new();
    let mut dfu: Vec<u8> = Vec::new();
    let mut bulk: Option<Vec<u8>> = None;
    for event in events {
        if !matches!(event, Event::BulkOut(..))
            && let Some(image) = bulk.take()
        {
            steps.push(format!("upload {}", tag_of(&image)));
        }
        match event {
            Event::ControlOut(setup, data) if setup.request_type == 0x40 => {
                let command = String::from_utf8_lossy(data.strip_suffix(&[0]).unwrap());
                match setup.request {
                    0 => steps.push(command.to_string()),
                    request => steps.push(format!("{command} (bRequest {request})")),
                }
            }
            Event::ControlOut(setup, _) if setup.request_type == 0x41 => bulk = Some(Vec::new()),
            Event::ControlOut(setup, data) if (setup.request_type, setup.request) == (0x21, 1) => {
                match (data.is_empty(), dfu.is_empty()) {
                    (false, _) => dfu.extend_from_slice(data),
                    (true, false) => {
                        steps.push(format!("dfu {}", tag_of(&dfu)));
                        dfu.clear();
                    }
                    (true, true) => steps.push("finish transfer".to_string()),
                }
            }
            Event::BulkOut(0x04, data) => bulk.as_mut().unwrap().extend_from_slice(data),
            Event::Reset => steps.push("reset".to_string()),
            Event::Wait(timeout) => steps.push(format!("wait {}s", timeout.as_secs())),
            Event::Hook(ibss) => steps.push(format!("hook {}", tag_of(ibss))),
            _ => {}
        }
    }
    steps
}

fn recovery_device(log: &Log) -> FakeDevice {
    let mut device = FakeDevice::with_log(Mode::Recovery2, SERIAL, log.clone());
    device.env.insert("boot-stage".into(), "2".into());
    device
}

#[tokio::test(start_paused = true)]
async fn a_dfu_device_is_taken_through_ibss_and_ibec_to_bootx() {
    let (root, tree) = tree("chain");
    let log = Log::default();
    let first = FakeDevice::with_log(Mode::Dfu, SERIAL, log.clone());
    let mut bus = FakeBus {
        devices: VecDeque::from([recovery_device(&log), recovery_device(&log)]),
        log: log.clone(),
    };
    let stages = Arc::new(Mutex::new(Vec::new()));
    let progress = {
        let stages = stages.clone();
        move |stage: BootStage| stages.lock().unwrap().push(stage)
    };
    let mut hook = RecordingHook { log: log.clone() };
    let mut hooks = Hooks {
        before_ibss: Some(&mut hook),
        progress: &progress,
    };
    let options = BootOptions {
        extra_boot_args: Some("serial=3".into()),
        timeout_scale: 10,
    };

    boot_restore_os(
        &tree,
        &identity(),
        TICKET,
        Box::new(first),
        &mut bus,
        &mut hooks,
        &options,
    )
    .await
    .unwrap();

    let events = log.lock().unwrap().clone();
    // The DFU device is opened as libirecovery opens it, before the hook runs.
    assert!(matches!(
        events[..3],
        [
            Event::SetConfiguration(1),
            Event::ClaimInterface(0, 0),
            Event::Hook(_)
        ]
    ));
    assert_eq!(
        timeline(&events),
        [
            "hook ibss",
            "dfu ibss",
            "reset",
            "wait 200s",
            "upload ibec",
            "go (bRequest 1)",
            "wait 200s",
            "getenv build-version",
            "getenv build-style",
            "getenv boot-stage",
            "getenv radio-error",
            "setenv auto-boot false",
            "saveenv",
            "upload rlgo",
            "setpicture 4",
            "bgcolor 0 0 0",
            "upload rtsc",
            "firmware",
            "getenv ramdisk-size",
            "upload rdsk",
            "getenv ramdisk-delay",
            "ramdisk",
            "upload rdtr",
            "devicetree",
            "upload rsep",
            "rsepfirmware",
            "upload rkrn",
            "finish transfer",
            "setenv boot-args rd=md0 nand-enable-reformat=1 -progress serial=3",
            "bootx (bRequest 1)",
        ]
    );

    // The hook saw the personalised iBSS that then went over DFU, followed by its CRC trailer.
    let ibss = std::fs::read(root.join("Firmware/dfu/iBSS.im4p")).unwrap();
    let personalised = stitch_component(&ibss, TICKET, None, &[]).unwrap();
    assert!(personalised.windows(TICKET.len()).any(|w| w == TICKET));
    let hooked = events.iter().find_map(|event| match event {
        Event::Hook(ibss) => Some(ibss.clone()),
        _ => None,
    });
    assert_eq!(hooked.as_ref(), Some(&personalised));
    let dnloaded: Vec<u8> = events
        .iter()
        .filter_map(|event| match event {
            Event::ControlOut(setup, data) if (setup.request_type, setup.request) == (0x21, 1) => {
                Some(data.clone())
            }
            _ => None,
        })
        .take_while(|data| !data.is_empty())
        .flatten()
        .collect();
    assert_eq!(&dnloaded[..dnloaded.len() - 16], personalised.as_slice());

    let stages = stages.lock().unwrap().clone();
    for stage in [
        BootStage::SendingIBSS,
        BootStage::WaitingForIBSS,
        BootStage::SendingIBEC,
        BootStage::WaitingForRecovery,
        BootStage::SendingComponent("RestoreRamDisk".to_string()),
        BootStage::BootingRestoreOS,
    ] {
        assert!(stages.contains(&stage), "{stage:?} in {stages:?}");
    }
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn ibec_must_come_back_in_recovery_mode() {
    let (root, tree) = tree("mode");
    let log = Log::default();
    let first = FakeDevice::with_log(Mode::Dfu, SERIAL, log.clone());
    let mut bus = FakeBus {
        devices: VecDeque::from([
            recovery_device(&log),
            FakeDevice::with_log(Mode::Dfu, SERIAL, log.clone()),
        ]),
        log: log.clone(),
    };
    let mut hooks = Hooks {
        before_ibss: None,
        progress: &|_| {},
    };
    let result = boot_restore_os(
        &tree,
        &identity(),
        TICKET,
        Box::new(first),
        &mut bus,
        &mut hooks,
        &BootOptions::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(BootError::UnexpectedMode {
            after: "iBEC",
            mode: Some(Mode::Dfu)
        })
    ));
    // Without a timeout scale, iBSS and iBEC get idevicerestore's 20 seconds.
    assert!(timeline(&log.lock().unwrap()).contains(&"wait 20s".to_string()));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_device_that_does_not_come_back_stops_the_boot() {
    let (root, tree) = tree("gone");
    let log = Log::default();
    let first = FakeDevice::with_log(Mode::Dfu, SERIAL, log.clone());
    let mut bus = FakeBus {
        devices: VecDeque::new(),
        log: log.clone(),
    };
    let mut hooks = Hooks {
        before_ibss: None,
        progress: &|_| {},
    };
    let result = boot_restore_os(
        &tree,
        &identity(),
        TICKET,
        Box::new(first),
        &mut bus,
        &mut hooks,
        &BootOptions::default(),
    )
    .await;
    assert!(matches!(
        result,
        Err(BootError::Reconnect { after: "iBSS", .. })
    ));
    std::fs::remove_dir_all(root).unwrap();
}

#[tokio::test]
async fn a_device_without_image4_is_refused_before_anything_is_sent() {
    let (root, tree) = tree("img3");
    let log = Log::default();
    let first = FakeDevice::with_log(Mode::Dfu, "CPID:8930 BDID:00 ECID:1 IBFL:00", log.clone());
    let mut bus = FakeBus {
        devices: VecDeque::new(),
        log: log.clone(),
    };
    let mut hooks = Hooks {
        before_ibss: None,
        progress: &|_| {},
    };
    let result = boot_restore_os(
        &tree,
        &identity(),
        TICKET,
        Box::new(first),
        &mut bus,
        &mut hooks,
        &BootOptions::default(),
    )
    .await;
    assert!(matches!(result, Err(BootError::NotImage4)));
    assert!(timeline(&log.lock().unwrap()).is_empty());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn the_boot_can_be_spawned() {
    fn assert_send<T: Send>(_: T) {}
    let tree = RestoreTree::open(std::env::temp_dir()).ok();
    if let Some(tree) = tree {
        let identity = Dictionary::new();
        let mut bus = FakeBus {
            devices: VecDeque::new(),
            log: Log::default(),
        };
        let mut hooks = Hooks {
            before_ibss: None,
            progress: &|_| {},
        };
        let options = BootOptions::default();
        let first = Box::new(FakeDevice::new(Mode::Dfu, SERIAL));
        assert_send(boot_restore_os(
            &tree, &identity, TICKET, first, &mut bus, &mut hooks, &options,
        ));
    }
}
