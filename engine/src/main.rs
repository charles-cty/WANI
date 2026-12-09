// SPDX-License-Identifier: Apache-2.0
use std::error::Error;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use wasmtime::Engine;
use wasmtime::wasmparser::{DataKind, ExternalKind, Parser, Payload, TypeRef};

#[path = "../config.rs"]
mod config;
#[path = "../standard_config.rs"]
mod standard_config;

const MAX_MODULE_BYTES: usize = 256 * 1024 * 1024;

fn address_bits(module: &[u8], code_module: bool) -> Result<u32, Box<dyn Error>> {
    let mut memory = None;
    let mut exported = false;
    let mut spawns_threads = false;
    let mut has_active_data = false;
    for payload in Parser::new(0).parse_all(module) {
        match payload? {
            Payload::ImportSection(imports) => {
                for import in imports.into_imports() {
                    let import = import?;
                    spawns_threads |= import.module == "wani_v6" && import.name == "thread_spawn";
                    if let TypeRef::Memory(ty) = import.ty {
                        if import.module != "wani_v6"
                            || import.name != "memory"
                            || (!code_module && !ty.shared)
                        {
                            return Err(
                                "the memory import must be shared and named `wani_v6.memory`"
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
            Payload::DataSection(segments) if spawns_threads => {
                for segment in segments {
                    has_active_data |= matches!(segment?.kind, DataKind::Active { .. });
                }
            }
            _ => {}
        }
    }
    if spawns_threads && has_active_data {
        return Err("threaded WANI modules require one-time initialization of shared data".into());
    }
    match memory {
        Some(memory) if exported || code_module => Ok(if memory.memory64 { 64 } else { 32 }),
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

    let code_module = std::env::args().nth(1).as_deref() == Some("--code-module");
    let address_bits = address_bits(&module, code_module)?;
    let mut creates_processes = false;
    for payload in Parser::new(0).parse_all(&module) {
        if let Payload::ImportSection(imports) = payload? {
            for import in imports.into_imports() {
                let import = import?;
                creates_processes |= import.module == "wani_v6" && import.name == "process_spawn";
            }
        }
    }
    let artifact = if address_bits == 32 {
        let engine = wasmtime_standard::Engine::new(&standard_config::aot_config()?)?;
        if code_module {
            engine.precompile_module(&module)?
        } else {
            let mut backing = None;
            for payload in Parser::new(0).parse_all(&module) {
                if let Payload::ImportSection(imports) = payload? {
                    for import in imports.into_imports() {
                        if let TypeRef::Memory(ty) = import?.ty {
                            let mut helper = wasm_encoder::Module::new();
                            let mut memories = wasm_encoder::MemorySection::new();
                            memories.memory(wasm_encoder::MemoryType {
                                minimum: ty.initial,
                                maximum: ty.maximum,
                                memory64: false,
                                shared: true,
                                page_size_log2: None,
                            });
                            helper.section(&memories);
                            let mut exports = wasm_encoder::ExportSection::new();
                            exports.export("memory", wasm_encoder::ExportKind::Memory, 0);
                            helper.section(&exports);
                            backing = Some(engine.precompile_module(&helper.finish())?);
                        }
                    }
                }
            }
            let backing = backing.unwrap_or_default();
            let mut artifact = (backing.len() as u32).to_le_bytes().to_vec();
            artifact.extend(backing);
            artifact.extend(engine.precompile_module(&module)?);
            artifact
        }
    } else {
        let engine = Engine::new(&config::aot_config()?)?;
        engine.precompile_module(&module)?
    };

    let mut output = io::stdout().lock();
    output.write_all(&(address_bits | if creates_processes { 0x100 } else { 0 }).to_le_bytes())?;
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
