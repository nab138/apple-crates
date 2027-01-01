// The shape every component patcher shares, ported from VPhonePatchKit's BufferedPatcher.
//
// Upstream each patcher is a `BufferedPatcher` subclass with `findAll()` and `apply()`; here a
// component is a plain `pub fn patch(buffer: &mut Buffer, context: &Context) -> Patches` that finds
// its sites and writes them in one pass. Every component shares one typed error so a stub returns
// `PatchError::NotPorted`, never `Ok`: an unfinished patch is visibly unavailable, as the project
// requires. `Records` is the emitter: a component pushes a site through it and only the sites the
// context's gate enables become records, exactly as upstream's `emit`/`gateAllows` do.

use crate::arm64::Disassembler;
use crate::binary::{Buffer, BufferError};
use crate::context::Context;
use crate::record::{PatchRecord, hex};

/// What a component patcher returns: the records it wrote, or a typed failure.
pub type Patches = Result<Vec<PatchRecord>, PatchError>;

#[derive(Debug, thiserror::Error)]
pub enum PatchError {
    /// A patch (or a whole component) whose port is not written yet. `unit` is the patch ID or the
    /// component name, so a caller sees exactly what is missing.
    #[error("{component}: {unit} is not ported yet")]
    NotPorted {
        component: &'static str,
        unit: &'static str,
    },
    #[error("{component}: {source}")]
    Format {
        component: &'static str,
        #[source]
        source: crate::binary::FormatError,
    },
    #[error(transparent)]
    Buffer(#[from] BufferError),
    #[error("{component}: {message}")]
    Message {
        component: &'static str,
        message: String,
    },
}

impl PatchError {
    /// The error a stub returns: this component (or patch) is not ported.
    pub fn not_ported(component: &'static str, unit: &'static str) -> PatchError {
        PatchError::NotPorted { component, unit }
    }
}

/// Accumulates the records a component writes, gating each on the context so only enabled patch
/// IDs are emitted. A component builds one, calls `emit`/`emit_string` per site, then `finish`.
pub struct Records<'ctx> {
    component: &'static str,
    context: &'ctx Context,
    disasm: Option<Disassembler>,
    records: Vec<PatchRecord>,
}

impl<'ctx> Records<'ctx> {
    pub fn new(component: &'static str, context: &'ctx Context) -> Records<'ctx> {
        Records {
            component,
            context,
            // The disassembler only fills the human before/after strings; a component still works
            // without it, so a failed handle is not fatal.
            disasm: Disassembler::new().ok(),
            records: Vec::new(),
        }
    }

    /// Whether a site with this patch ID would be written, before doing the work to build it.
    pub fn allows(&self, id: &str) -> bool {
        self.context.gate.allows(id)
    }

    /// The machine this component patches for, so a patch can apply its own version applicability
    /// (the gate is preset on/off only; iOS/cloudOS gating is the patch's, as upstream's `isEnabled`).
    pub(crate) fn context(&self) -> &Context {
        self.context
    }

    /// Record a code patch and write its bytes into `buffer`, disassembling before/after for the
    /// log. Skipped, leaving the buffer untouched, when the gate disables `id`. `virtual_address`
    /// is the site's VA for a Mach-O component, or `None` for a raw image.
    pub fn emit(
        &mut self,
        buffer: &mut Buffer,
        offset: usize,
        patch: &[u8],
        virtual_address: Option<u64>,
        id: &str,
        description: &str,
    ) -> Result<(), BufferError> {
        if !self.context.gate.allows_reporting(id, self.component) {
            return Ok(());
        }
        let original = buffer.bytes(offset, patch.len())?.to_vec();
        let before = self.disasm_string(&original, offset as u64);
        let after = self.disasm_string(patch, offset as u64);
        buffer.write_bytes(offset, patch)?;
        self.records.push(PatchRecord {
            after_disasm: after,
            before_disasm: before,
            component: self.component.to_string(),
            file_offset: offset,
            original_bytes: original,
            patch_description: description.to_string(),
            patch_id: id.to_string(),
            patched_bytes: patch.to_vec(),
            virtual_address,
        });
        Ok(())
    }

    /// Record a string/data patch (not disassemblable): the before disasm is empty and the after
    /// is the quoted text, as upstream's `emitString` writes it.
    pub fn emit_string(
        &mut self,
        buffer: &mut Buffer,
        offset: usize,
        data: &[u8],
        id: &str,
        description: &str,
    ) -> Result<(), BufferError> {
        if !self.context.gate.allows_reporting(id, self.component) {
            return Ok(());
        }
        let original = buffer.bytes(offset, data.len())?.to_vec();
        let text = match std::str::from_utf8(data) {
            Ok(text) => text.to_string(),
            Err(_) => hex(data),
        };
        buffer.write_bytes(offset, data)?;
        self.records.push(PatchRecord {
            after_disasm: format!("\"{text}\""),
            before_disasm: String::new(),
            component: self.component.to_string(),
            file_offset: offset,
            original_bytes: original,
            patch_description: description.to_string(),
            patch_id: id.to_string(),
            patched_bytes: data.to_vec(),
            virtual_address: None,
        });
        Ok(())
    }

    /// The records written so far, in the order they were emitted.
    pub fn finish(self) -> Vec<PatchRecord> {
        self.records
    }

    fn disasm_string(&self, bytes: &[u8], address: u64) -> String {
        self.disasm
            .as_ref()
            .and_then(|disasm| disasm.disassemble_one(bytes, address))
            .map(|insn| insn.disasm_string())
            .unwrap_or_else(|| "???".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arm64;
    use crate::context::Gate;

    #[test]
    fn emits_only_enabled_patch_ids() {
        let mut context = Context::unrestricted();
        context.gate = Gate::plan(
            ["demo-on".to_string(), "demo-off".to_string()],
            ["demo-on".to_string()],
        );
        let mut buffer = Buffer::new(vec![0u8; 8]);
        let mut records = Records::new("demo", &context);
        records
            .emit(
                &mut buffer,
                0,
                &arm64::constants::NOP.to_le_bytes(),
                None,
                "demo-on",
                "on",
            )
            .unwrap();
        records
            .emit(
                &mut buffer,
                4,
                &arm64::constants::RET.to_le_bytes(),
                None,
                "demo-off",
                "off",
            )
            .unwrap();
        let written = records.finish();
        assert_eq!(written.len(), 1);
        assert_eq!(written[0].patch_id, "demo-on");
        // The disabled site left the buffer alone.
        assert_eq!(buffer.u32_at(4), Some(0));
    }
}
