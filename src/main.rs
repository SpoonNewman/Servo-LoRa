# [derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy)]
pub enum MsgType {
    Cmd,         // Base -> Skull
    Telemetry,   // Skull -> Base
    Beacon,      // Base -> Skull (homing)
    Ack,         // Either direction
    Ota,         // Base -> Skull (trigger/status)
    Config,      // Base -> Skull (set) or Skull -> Base (ack)
}

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Frame<T> {
    pub v: u8,        // version = 1
    pub kind: MsgType,
    pub seq: u32,
    pub payload: T,   // postcard-encoded, then AEAD-encrypted
}

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub enum Command {
    Rtb, Land, Dock, Beep, SetMode(u8),
}

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Telemetry {
    pub batt_mv: u16,
    pub mode: u8,
    pub pkt_rssi: i16,   // last packet RSSI (skull->base)
}

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Beacon {
    pub pad_id: u8,
    pub tick: u32,
}

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct OtaStart { pub version: u32, pub job_id: u32 }

# [derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct ConfigKv { pub key: heapless::String<24>, pub val: heapless::String<24> }

######

use anyhow::Result;
use chacha20poly1305::{aead::{Aead, KeyInit}, ChaCha20Poly1305, Key, Nonce};
use linux_embedded_hal::{spidev::{Spidev, SpidevOptions, SpiModeFlags}, CdevPin, Delay};
use postcard::{from_bytes, to_allocvec};
use rand::RngCore;
use std::{fs::File, time::Duration};
use tokio::{task, time::sleep};

# [tokio::main]
async fn main() -> Result<()> {
    // ---- radio init ----
    let mut spi = Spidev::open("/dev/spidev0.0")?;
    let opts = SpidevOptions::new().bits_per_word(8).max_speed_hz(1_000_000)
        .mode(SpiModeFlags::SPI_MODE_0).build();
    spi.configure(&opts)?;
    let chip = File::open("/dev/gpiochip0")?;
    let cs  = CdevPin::new(&chip, 8)?;   // adjust for your HAT
    let rst = CdevPin::new(&chip, 17)?;
    let mut lora = sx127x_lora::LoRa::new(spi, cs, rst, 915, Delay)?;
    lora.set_tx_power(17, 1);

    // ---- crypto ----
    let key = Key::from_slice(&[0x42; 32]); // replace with a real PSK
    let aead = ChaCha20Poly1305::new(key);

    // ---- tasks ----
    let mut seq: u32 = 1;

    // Telemetry
    let mut lora_tx = lora.clone();
    let aead_tx = aead.clone();
    task::spawn(async move {
        loop {
            // TODO: read real battery/mode
            let t = Telemetry { batt_mv: 3720, mode: 2, pkt_rssi: 0 };
            let frame = Frame { v:1, kind: MsgType::Telemetry, seq: next(&mut seq), payload: t };
            let _ = send_encrypted(&mut lora_tx, &aead_tx, &frame);
            sleep(Duration::from_secs(10)).await;
        }
    });

    // RX loop
    loop {
        if let Ok(n) = lora.poll_irq(Some(5)) {
            let buf = lora.read_packet();
            if n < 13 { continue; }
            if let Some(frame) = decrypt_frame(&aead, &buf[..n]) {
                match frame.kind {
                    MsgType::Cmd => {
                        if let Ok(cmd) = from_bytes::<Command>(&frame.payload_bytes) {
                            handle_cmd(cmd).await?;
                            send_ack(&mut lora, &aead, frame.seq)?;
                        }
                    }
                    MsgType::Ota => {
                        if let Ok(o) = from_bytes::<OtaStart>(&frame.payload_bytes) {
                            trigger_ota(o).await?;
                            send_ack(&mut lora, &aead, frame.seq)?;
                        }
                    }
                    MsgType::Config => { /* set key/val, persist, ack */ }
                    MsgType::Beacon => { /* update homing state with RSSI/SNR */ }
                    _ => {}
                }
            }
        }
    }
}

// ---- helpers (sketches) ----

fn next(seq: &mut u32) -> u32 { let s=*seq; *seq = seq.wrapping_add(1); s }

fn send_encrypted<T: serde::Serialize>(
    lora: &mut sx127x_lora::LoRa<_,_,_,_>,
    aead: &ChaCha20Poly1305,
    frame: &Frame<T>
) -> Result<()> {
    let plain = to_allocvec(frame)?;
    let mut nonce = [0u8; 12]; rand::thread_rng().fill_bytes(&mut nonce);
    let ct = aead.encrypt(Nonce::from_slice(&nonce), plain.as_ref())?;
    let mut pkt = Vec::with_capacity(12 + ct.len()); pkt.extend_from_slice(&nonce); pkt.extend_from_slice(&ct);
    let _ = lora.transmit_payload(pkt, pkt.len())?;
    Ok(())
}

fn decrypt_frame<'a>(
    aead: &ChaCha20Poly1305,
    pkt: &'a [u8]
) -> Option<Decrypted<'a>> {
    if pkt.len() < 13 { return None; }
    let (nonce, ct) = pkt.split_at(12);
    let plain = aead.decrypt(Nonce::from_slice(nonce), ct).ok()?;
    Some(Decrypted { payload_bytes: plain }) // then postcard::from_bytes later
}

struct Decrypted<'a> { payload_bytes: Vec<u8> }

async fn handle_cmd(cmd: Command) -> Result<()> {
    match cmd {
        Command::Rtb => http("http://127.0.0.1:3030/rtb").await?,
        Command::Land => http("http://127.0.0.1:3030/land").await?,
        Command::Dock => http("http://127.0.0.1:3030/dock").await?,
        Command::Beep => http("http://127.0.0.1:3030/beep").await?,
        Command::SetMode(m) => http(&format!("http://127.0.0.1:3030/mode/{}", m)).await?,
    }
    Ok(())
}

async fn http(url: &str) -> Result<()> { let _ = reqwest::Client::new().post(url).send().await?; Ok(()) }

async fn trigger_ota(o: OtaStart) -> Result<()> {
    // E.g., start your updater unit or AWS IoT Jobs agent
    // std::process::Command::new("systemctl").args(["start","skull-updater"]).spawn()?;
    println!("Starting OTA {:?}", o);
    Ok(())
}

fn send_ack(
    lora: &mut sx127x_lora::LoRa<_,_,_,_>,
    aead: &ChaCha20Poly1305,
    seq: u32
) -> Result<()> {
    let frame = Frame { v:1, kind: MsgType::Ack, seq, payload: () };
    send_encrypted(lora, aead, &frame)
}