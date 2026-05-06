#![no_main]
#![no_std]
extern crate alloc;

use risc0_zkvm::guest::env;

risc0_zkvm::guest::entry!(main);

fn main() {
    let ambient_heat: u32 = env::read();
    let prev_hash:[u8; 32] = env::read();

    let mut output = [0u8; 36];
    output[0..4].copy_from_slice(&ambient_heat.to_le_bytes());
    output[4..36].copy_from_slice(&prev_hash);

    env::commit_slice(&output);
}
