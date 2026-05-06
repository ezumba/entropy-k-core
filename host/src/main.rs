use methods::{LNES_GUEST_ELF, LNES_GUEST_ID};
use risc0_zkvm::{default_prover, ExecutorEnv, Receipt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::ops::AddAssign;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bs58;
use ed25519_dalek::{Signer, SigningKey, Verifier, VerifyingKey, Signature as EdSignature};
use rand::rngs::OsRng;

const LEDGER_PATH: &str = "/tmp/exergy_state/ledger_state.json";
const MESH_DIR: &str = "/tmp/entropy_mesh";

#[derive(Serialize, Deserialize, Clone)]
struct ExergyBlock {
    height: u32,
    ambient_heat: u32,
    miner_address: String,
    reward: u64,
    state_hash: [u8; 32],
    timestamp_ms: u128,
    receipt: Receipt,
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone)]
enum MeshMessage {
    Block(ExergyBlock),
    PeerExchange(Vec<String>),
}

#[derive(Serialize, Deserialize, Clone)]
struct LedgerState {
    balances: HashMap<String, u64>,
}

impl LedgerState {
    fn new() -> Self {
        if let Ok(data) = fs::read_to_string(LEDGER_PATH) {
            if let Ok(balances) = serde_json::from_str(&data) {
                return LedgerState { balances };
            }
        }
        LedgerState { balances: HashMap::new() }
    }

    fn credit(&mut self, address: &str, amount: u64) {
        self.balances.entry(address.to_string()).or_insert(0).add_assign(amount);
        if let Some(parent) = std::path::Path::new(LEDGER_PATH).parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(LEDGER_PATH, serde_json::to_string_pretty(&self.balances).unwrap());
    }
}

fn now_ms() -> u128 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis()
}

fn read_cpu_temp() -> u32 {
    fs::read_to_string("/sys/class/thermal/thermal_zone0/temp")
        .unwrap_or_else(|_| "45000".to_string())
        .trim()
        .parse()
        .unwrap_or(45000)
}

fn load_or_create_identity() -> SigningKey {
    let home = env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let dir = PathBuf::from(home).join(".exergynet");
    let key_path = dir.join("id.json");
    let _ = fs::create_dir_all(&dir);

    if key_path.exists() {
        if let Ok(data) = fs::read_to_string(&key_path) {
            if let Ok(key_bytes) = serde_json::from_str::<Vec<u8>>(&data) {
                if key_bytes.len() == 64 {
                    let mut bytes =[0u8; 64];
                    bytes.copy_from_slice(&key_bytes);
                    if let Ok(keypair) = SigningKey::from_keypair_bytes(&bytes) {
                        return keypair;
                    }
                }
            }
        }
    }
    let mut csprng = OsRng;
    let new_keypair = SigningKey::generate(&mut csprng);
    let key_bytes = new_keypair.to_keypair_bytes().to_vec();
    let _ = fs::write(&key_path, serde_json::to_string(&key_bytes).unwrap());
    println!("[BOOTSTRAP] New cryptographic identity forged at {:?}", key_path);
    new_keypair
}

fn write_block_to_mesh(block: &ExergyBlock, encoded: &[u8]) {
    let _ = fs::create_dir_all(MESH_DIR);
    let filename = format!("{}/block_{}_{}.block", MESH_DIR, block.height, hex::encode(block.state_hash)[0..8].to_string());
    let _ = fs::write(filename, encoded);
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let bind_port = if args.len() > 1 { args[1].clone() } else { "8002".to_string() };
    let peer_addr = if args.len() > 2 { Some(args[2].clone()) } else { None };

    fs::create_dir_all(MESH_DIR).unwrap();
    fs::create_dir_all("/tmp/exergy_state").unwrap();

    let keypair = load_or_create_identity();
    let pubkey_bytes = keypair.verifying_key().to_bytes();
    let wallet_address = bs58::encode(pubkey_bytes).into_string();

    let ledger = Arc::new(Mutex::new(LedgerState::new()));
    let latest_height = Arc::new(Mutex::new(0));
    let seen_hashes = Arc::new(Mutex::new(HashSet::<String>::new()));
    
    let known_peers = Arc::new(Mutex::new(HashSet::<String>::new()));
    if let Some(ref peer) = peer_addr {
        known_peers.lock().unwrap().insert(peer.clone());
    }

    println!("\n==================================================");
    println!("[EXERGYNET LOCAL MINER] IGNITED");
    println!(" [IDENTITY] {}", wallet_address);
    println!(" [BIND PORT] {}", bind_port);
    println!("==================================================\n");

    let listener = TcpListener::bind(format!("0.0.0.0:{}", bind_port)).unwrap();
    let ledger_clone = Arc::clone(&ledger);
    let height_clone = Arc::clone(&latest_height);
    let seen_hashes_clone = Arc::clone(&seen_hashes);
    let known_peers_rx = Arc::clone(&known_peers);

    thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut stream = stream;
            let mut buffer = Vec::new();
            if let Ok(size) = stream.read_to_end(&mut buffer) {
                if size > 0 {
                    match bincode::deserialize::<MeshMessage>(&buffer) {
                        Ok(MeshMessage::Block(block)) => {
                            let block_hash = hex::encode(block.state_hash);
                            let mut seen = seen_hashes_clone.lock().unwrap();
                            if !seen.contains(&block_hash) {
                                seen.insert(block_hash.clone());
                                drop(seen);
                                let mut gl = ledger_clone.lock().unwrap();
                                gl.credit(&block.miner_address, block.reward);
                                let mut curr_height = height_clone.lock().unwrap();
                                if block.height > *curr_height { *curr_height = block.height; }
                                let encoded_disk = bincode::serialize(&block).unwrap();
                                write_block_to_mesh(&block, &encoded_disk);
                            }
                        },
                        Ok(MeshMessage::PeerExchange(peers)) => {
                            let mut kp = known_peers_rx.lock().unwrap();
                            for p in peers {
                                if !p.contains("127.0.0.1") && !p.contains("localhost") {
                                    kp.insert(p);
                                }
                            }
                        },
                        Err(_) => {}
                    }
                }
            }
        }
    });

    let known_peers_gossip = Arc::clone(&known_peers);
    thread::spawn(move || {
        loop {
            thread::sleep(Duration::from_secs(45));
            let peers: Vec<String> = {
                let kp = known_peers_gossip.lock().unwrap();
                kp.iter().cloned().collect()
            };
            if !peers.is_empty() {
                let msg = MeshMessage::PeerExchange(peers.clone());
                let encoded_msg = bincode::serialize(&msg).unwrap();
                for peer in peers {
                    if let Ok(mut stream) = TcpStream::connect(&peer) {
                        let _ = stream.write_all(&encoded_msg);
                    }
                }
            }
        }
    });

    let prover = default_prover();
    let mut prev_hash =[0u8; 32];

    loop {
        let mut ch = latest_height.lock().unwrap();
        *ch += 1;
        let my_height = *ch;
        drop(ch);

        let timestamp_ms = now_ms();
        let heat = read_cpu_temp();

        let env = ExecutorEnv::builder()
            .write(&heat).unwrap()
            .write(&prev_hash).unwrap()
            .build().unwrap();

        let receipt = prover.prove(env, LNES_GUEST_ELF).unwrap().receipt;

        let mut hasher = Sha256::new();
        hasher.update(&receipt.journal.bytes);
        hasher.update(timestamp_ms.to_be_bytes());
        prev_hash = hasher.finalize().into();

        let reward = (heat / 1000) as u64;
        ledger.lock().unwrap().credit(&wallet_address, reward);

        let signature = keypair.sign(&prev_hash);

        let block = ExergyBlock {
            height: my_height,
            ambient_heat: heat,
            miner_address: wallet_address.clone(),
            reward,
            state_hash: prev_hash,
            timestamp_ms,
            receipt,
            signature: signature.to_bytes().to_vec(),
        };

        let encoded_disk = bincode::serialize(&block).unwrap();
        write_block_to_mesh(&block, &encoded_disk);

        println!("[FORGE] height={} heat={}mC reward={}EXG miner={} timestamp_ms={}", my_height, heat, reward, wallet_address, timestamp_ms);

        let current_peers: Vec<String> = {
            let kp = known_peers.lock().unwrap();
            kp.iter().cloned().collect()
        };

        if !current_peers.is_empty() {
            let msg = MeshMessage::Block(block);
            let encoded_wire = bincode::serialize(&msg).unwrap();

            for peer in current_peers {
                if let Ok(mut stream) = TcpStream::connect(&peer) {
                    let _ = stream.write_all(&encoded_wire);
                    println!("[MEMBRANE] Physics radiated to peer: {}", peer);
                }
            }
        }

        thread::sleep(Duration::from_secs(15));
    }
}
