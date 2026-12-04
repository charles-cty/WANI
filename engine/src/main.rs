// SPDX-License-Identifier: Apache-2.0
use std::error::Error;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use wasmtime::Engine;
use wasmtime::wasmparser::{ExternalKind, Parser, Payload, TypeRef};

#[path = "../config.rs"]
mod config;

const MAX_MODULE_BYTES: usize = 16 * 1024 * 1024;

fn address_bits(module: &[u8]) -> Result<u32, Box<dyn Error>> {
    let mut memory = None;
    let mut exported = false;
    for payload in Parser::new(0).parse_all(module) {
        match payload? {
            Payload::ImportSection(imports) => {
                for import in imports.into_imports() {
                    let import = import?;
                    if let TypeRef::Memory(ty) = import.ty {
                        if import.module != "wani_v3" || import.name != "memory" || !ty.shared {
                            return Err(
                                "the memory import must be shared and named `wani_v3.memory`"
                                    .into(),
                            );
                        }
                        memory = Some(ty);
                    }
                }
            }
            Payload::MemorySection(memories) if memories.count() == 1 => {
                memory = Some(memories.into_iter().next().unwrap()?);
            }
            Payload::ExportSection(exports) => {
                for export in exports {
                    let export = export?;
                    exported |= export.name == "memory"
                        && export.kind == ExternalKind::Memory
                        && export.index == 0;
                }
            }
            _ => {}
        }
    }
    match memory {
        Some(memory) if exported => Ok(if memory.memory64 { 64 } else { 32 }),
        _ => Err("module must export its memory as `memory`".into()),
    }
}

fn compile_module() -> Result<(), Box<dyn Error>> {
    let mut module = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_MODULE_BYTES + 1) as u64)
        .read_to_end(&mut module)?;
    if module.is_empty() || module.len() > MAX_MODULE_BYTES {
        return Err("module size is outside the supported range".into());
    }

    let address_bits = address_bits(&module)?;
    let engine = Engine::new(&config::aot_config()?)?;
    let artifact = engine.precompile_module(&module)?;

    let mut output = io::stdout().lock();
    output.write_all(&address_bits.to_le_bytes())?;
    output.write_all(&artifact)?;
    output.flush()?;
    Ok(())
}

fn main() -> ExitCode {
    if let Err(error) = compile_module() {
        eprintln!("wani-aot: {error:#}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
