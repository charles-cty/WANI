// SPDX-License-Identifier: Apache-2.0
use std::error::Error;
use std::io::{self, Read, Write};
use std::process::ExitCode;
use wasmtime::{Config, Engine};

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

    let mut config = Config::new();
    config.target("x86_64-pc-windows-msvc")?;
    config.wasm_memory64(true);
    config.wasm_multi_memory(false);
    config.consume_fuel(true);
    let engine = Engine::new(&config)?;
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
