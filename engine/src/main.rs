// SPDX-License-Identifier: Apache-2.0
use std::error::Error;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use wasmtime::Engine;

#[path = "../config.rs"]
mod config;

const MAX_MODULE_BYTES: usize = 16 * 1024 * 1024;

fn compile_module() -> Result<(), Box<dyn Error>> {
    let mut module = Vec::new();
    io::stdin()
        .lock()
        .take((MAX_MODULE_BYTES + 1) as u64)
        .read_to_end(&mut module)?;
    if module.is_empty() || module.len() > MAX_MODULE_BYTES {
        return Err("module size is outside the supported range".into());
    }

    let engine = Engine::new(&config::aot_config()?)?;
    let artifact = engine.precompile_module(&module)?;

    let mut output = io::stdout().lock();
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
