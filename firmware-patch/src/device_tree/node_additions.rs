// Ports FirmwarePatcher/DeviceTree/DeviceTreeNodeAdditions.swift.

use crate::device_tree::{AddChildNodePatch, PropertyDefinition, PropertyValue};

fn int(name: &'static str, length: usize, value: u64) -> PropertyDefinition {
    PropertyDefinition {
        name,
        length,
        flags: 0,
        value: PropertyValue::Integer(value),
    }
}

fn string(name: &'static str, length: usize, value: &'static str) -> PropertyDefinition {
    PropertyDefinition {
        name,
        length,
        flags: 0,
        value: PropertyValue::String(value),
    }
}

fn bytes(name: &'static str, length: usize, value: Vec<u8>) -> PropertyDefinition {
    PropertyDefinition {
        name,
        length,
        flags: 0,
        value: PropertyValue::Bytes(value),
    }
}

const PRODUCT: &[&str] = &["device-tree", "product"];
const ARM_IO: &[&str] = &["device-tree", "arm-io"];

/// Nodes a real iPhone17,3 (D47AP) has and vphone600 lacks, applied with
/// `include_identity_patches`. The values are D47AP's own, byte for byte. A parent comes
/// before its children: the list is applied in order against the tree it builds.
pub fn experimental_node_additions() -> Vec<AddChildNodePatch> {
    vec![
        // Without /product/camera, MobileGestalt says there is no still camera and SpringBoard
        // hides Camera.app; first-boot clients read more of it than the minimal set.
        AddChildNodePatch {
            parent_path: PRODUCT,
            node_name: "camera",
            properties: vec![
                int("aggregate-cam-photo-zoom", 4, 0x7D0),
                int("aggregate-cam-video-zoom", 4, 0x4B0),
                int("aggregate-camera", 4, 1),
                int("auto-focus", 4, 1),
                int("auto-low-light-video", 4, 1),
                int("camera-hdr-version", 4, 3),
                int("camera-ui-version", 4, 2),
                int("deferred-processing", 4, 1),
                int("flash", 4, 1),
                int("front-auto-focus", 4, 1),
                int("front-auto-hdr", 4, 1),
                int("front-burst", 4, 1),
                int("front-burst-image-duration", 4, 100),
                int("front-flash-capability", 4, 1),
                int("front-hdr", 4, 1),
                int("front-hdr-on", 4, 1),
                int("front-low-light-photo", 4, 1),
                int("front-max-burst-length", 4, 600),
                int("front-max-slomo-video-fps-1080p", 4, 120),
                int("front-max-slomo-video-fps-720p", 4, 120),
                int("front-max-video-fps-1080p", 4, 60),
                int("front-max-video-fps-4k", 4, 60),
                int("front-max-video-fps-720p", 4, 60),
                int("front-max-video-zoom", 4, 1),
                int("front-slowmo", 4, 1),
                bytes("front-stage-light-portrait", 0, vec![]),
                int("front-variable-frame-rate", 4, 1),
                int("live-effects", 4, 1),
                int("live-photo-auto", 4, 1),
                int("live-photo-capture", 4, 1),
                int("moment-capture", 4, 1),
                int("p3-color-space-video-recording", 4, 1),
                int("panorama", 4, 1),
                int("pearl-camera", 4, 1),
                int("photo-capture-on-touch-down", 4, 1),
                bytes("photos-live-video-rendering", 0, vec![]),
                int("pipelined-stillimage-capability", 4, 1),
                int("portrait-lighting-strength", 4, 1),
                int("post-effects", 4, 1),
                int("rear-auto-hdr", 4, 1),
                int("rear-burst", 4, 1),
                int("rear-burst-image-duration", 4, 100),
                int("rear-cam-sup-wide-af-capability", 4, 1),
                int("rear-cam-superwide-capability", 4, 1),
                int("rear-hdr", 4, 1),
                int("rear-hdr-on", 4, 1),
                int("rear-low-light-photo", 4, 1),
                int("rear-max-burst-length", 4, 600),
                int("rear-max-slomo-video-fps-1080p", 4, 240),
                int("rear-max-slomo-video-fps-720p", 4, 240),
                int("rear-max-video-fps-1080p", 4, 60),
                int("rear-max-video-fps-4k", 4, 60),
                int("rear-max-video-fps-720p", 4, 60),
                int("rear-max-video-frame_rate", 4, 60),
                int("rear-max-video-zoom", 4, 3),
                int("rear-slowmo", 4, 1),
                bytes("rear-stage-light-portrait", 0, vec![]),
                int("rear-variable-frame-rate", 4, 1),
                int("spatial-over-capture", 4, 1),
                int("stage-light-portrait-preview", 4, 1),
                int("video-cap", 4, 2),
                int("video-stills", 4, 1),
            ],
            patch_id: "devicetree-cfw-product_camera_node",
            description: "Add /product/camera node with full iPhone17,3 D47AP property set (62 props)",
        },
        AddChildNodePatch {
            parent_path: PRODUCT,
            node_name: "facetime",
            properties: vec![
                int("bitrate-2g", 4, 100),
                int("bitrate-3g", 4, 228),
                int("bitrate-lte", 4, 228),
                int("bitrate-wifi", 4, 2000),
                bytes(
                    "decoding",
                    48,
                    vec![
                        0x40, 0x01, 0x00, 0x00, 0x0F, 0x00, 0xF0, 0x00, 0x40, 0x01, 0x00, 0x00,
                        0x1E, 0x00, 0xF0, 0x00, 0xE0, 0x01, 0x00, 0x00, 0x0F, 0x00, 0x70, 0x01,
                        0xE0, 0x01, 0x00, 0x00, 0x1E, 0x00, 0x70, 0x01, 0x80, 0x02, 0x00, 0x00,
                        0x1E, 0x00, 0xE0, 0x01, 0x00, 0x04, 0x00, 0x00, 0x1E, 0x00, 0x00, 0x03,
                    ],
                ),
                bytes(
                    "encoding",
                    56,
                    vec![
                        0x40, 0x01, 0x00, 0x00, 0x0F, 0x00, 0xF0, 0x00, 0x40, 0x01, 0x00, 0x00,
                        0x1E, 0x00, 0xF0, 0x00, 0xE0, 0x01, 0x00, 0x00, 0x0F, 0x00, 0x70, 0x01,
                        0xE0, 0x01, 0x00, 0x00, 0x1E, 0x00, 0x70, 0x01, 0x80, 0x02, 0x00, 0x00,
                        0x1E, 0x00, 0xE0, 0x01, 0x00, 0x04, 0x00, 0x00, 0x1E, 0x00, 0x00, 0x03,
                        0x00, 0x05, 0x00, 0x00, 0x1E, 0x00, 0xD0, 0x02,
                    ],
                ),
                int("pref-decoding", 8, 0x0300_001E_0000_0400),
                int("tnr-mode-back", 4, 10),
                int("tnr-mode-front", 4, 10),
            ],
            patch_id: "devicetree-cfw-product_facetime_node",
            description: "Add /product/facetime node with full iPhone17,3 D47AP property set (9 props)",
        },
        // `supports-spatial-audio-capture` and `supports-audio-mix` go again afterwards
        // (`devicetree-cfw-product_audio_microphone_array`): no VM has D47's microphone array.
        AddChildNodePatch {
            parent_path: PRODUCT,
            node_name: "audio",
            properties: vec![
                int("acoustic-id", 4, 8018),
                int("actuator-cpms-bgd_100ms", 8, 0x0000_0EEF_0000_01F4),
                int("actuator-cpms-bgd_inst", 8, 0x0000_1DB0_0000_06D6),
                int("enabledChannels", 4, 15),
                int("historyChannels", 4, 15),
                string("mic-trim-gains-0", 12, "syscfg/MiGH"),
                string("mic-trim-gains-2", 12, "syscfg/MiGB"),
                int("mic-trim-gains-key-cnt", 4, 2),
                int("speaker-cpms-bgd_100ms", 8, 0x0000_2328_0000_04B0),
                int("speaker-cpms-bgd_1s", 8, 0x0000_2328_0000_04B0),
                int("speaker-cpms-bgd_inst", 8, 0x0000_2328_0000_04B0),
                string("speaker-thiele-small-0", 12, "syscfg/SpPH"),
                int("speaker-thiele-small-key-cnt", 4, 1),
                string("speaker-trim-gains-0", 12, "syscfg/SpGH"),
                int("speaker-trim-gains-key-cnt", 4, 1),
                int("stereo-sound-recording", 4, 1),
                int("supportedChannels", 4, 15),
                int("supports-advanced-vp-chatflavor", 4, 1),
                int("supports-always-listening", 4, 1),
                int("supports-audio-mix", 4, 1),
                int("supports-auto-mic-mode", 4, 1),
                int("supports-barge-in", 4, 1),
                int("supports-concurrent-hp-lp-mics", 4, 1),
                int("supports-mic-modes-telephony", 4, 1),
                int("supports-spatial-audio-capture", 4, 1),
                int("supports-spatial-facetime", 4, 1),
                bytes(
                    "use-case-client-format",
                    96,
                    vec![
                        0x61, 0x64, 0x6E, 0x73, 0x80, 0xBB, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
                        0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x69, 0x72, 0x69, 0x73,
                        0x80, 0x3E, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x73, 0x74, 0x70, 0x6C, 0x80, 0x3E, 0x00, 0x00,
                        0x04, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ],
                ),
                bytes(
                    "use-case-dsp-in-format",
                    160,
                    vec![
                        0x64, 0x6B, 0x74, 0x6D, 0x80, 0xBB, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
                        0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x61, 0x64, 0x6E, 0x73,
                        0x80, 0xBB, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x64, 0x76, 0x70, 0x73, 0x80, 0xBB, 0x00, 0x00,
                        0x04, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x69, 0x72, 0x69, 0x73, 0x80, 0x3E, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00,
                        0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x73, 0x74, 0x70, 0x6C,
                        0x80, 0x3E, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00, 0x04, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00,
                    ],
                ),
                int("use-case-struct-version", 4, 1),
                int("voiceTriggerChannels", 4, 1),
                int("wireless-splitter", 4, 1),
            ],
            patch_id: "devicetree-cfw-product_audio_node",
            description: "Add /product/audio node with full iPhone17,3 D47AP property set (31 props)",
        },
        AddChildNodePatch {
            parent_path: PRODUCT,
            node_name: "iopm",
            properties: vec![int("aot-linger-time-ms", 4, 0), int("aot-mode", 4, 13)],
            patch_id: "devicetree-cfw-product_iopm_node",
            description: "Add /product/iopm node with aot-mode=13 + aot-linger-time-ms=0 (2 props)",
        },
        // Stubs that carry only the camera properties userland walks: no `compatible`, `reg`
        // or interrupts, so no ISP or SMC driver binds to hardware the VM does not have.
        AddChildNodePatch {
            parent_path: ARM_IO,
            node_name: "smc",
            properties: Vec::new(),
            patch_id: "devicetree-cfw-arm_io_smc_stub",
            description: "Add /arm-io/smc empty stub (parent for smc-ext-charger chain)",
        },
        AddChildNodePatch {
            parent_path: &["device-tree", "arm-io", "smc"],
            node_name: "iop-smc-nub",
            properties: Vec::new(),
            patch_id: "devicetree-cfw-arm_io_smc_iop_smc_nub_stub",
            description: "Add /arm-io/smc/iop-smc-nub empty stub (parent for smc-ext-charger)",
        },
        AddChildNodePatch {
            parent_path: &["device-tree", "arm-io", "smc", "iop-smc-nub"],
            node_name: "smc-ext-charger",
            properties: vec![string("camera-driver", 14, "AppleH16CamIn")],
            patch_id: "devicetree-cfw-arm_io_smc_ext_charger_camera_driver",
            description: "Add /arm-io/smc/iop-smc-nub/smc-ext-charger with camera-driver='AppleH16CamIn'",
        },
        AddChildNodePatch {
            parent_path: ARM_IO,
            node_name: "isp",
            properties: vec![int("camera-front", 4, 1), int("camera-rear", 4, 1)],
            patch_id: "devicetree-cfw-arm_io_isp_camera_flags",
            description: "Add /arm-io/isp stub with camera-front=1 + camera-rear=1",
        },
        AddChildNodePatch {
            parent_path: ARM_IO,
            node_name: "ispRtb",
            properties: vec![int("camera-front", 4, 1), int("camera-rear", 4, 1)],
            patch_id: "devicetree-cfw-arm_io_isp_rtb_camera_flags",
            description: "Add /arm-io/ispRtb stub with camera-front=1 + camera-rear=1",
        },
    ]
}
