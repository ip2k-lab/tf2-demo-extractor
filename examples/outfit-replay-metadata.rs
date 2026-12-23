//! Read-only acceptance helper: source manifest facts without audio or identities.
//! Keep both input and generated manifest outside Git.
use anyhow::{Result, bail};
use bitbuffer::BitRead;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{cell::RefCell, fs, io::Write, rc::Rc};
use tf_demo_parser::{
    Demo, ParserState,
    demo::{
        data::DemoTick,
        header::Header,
        message::{Message, MessageType},
        parser::{DemoHandler, MessageHandler, RawPacketStream},
    },
};

#[derive(Clone)]
struct Clock(Rc<RefCell<Option<f64>>>);
impl MessageHandler for Clock {
    type Output = ();
    fn does_handle(kind: MessageType) -> bool {
        kind == MessageType::ServerInfo
    }
    fn handle_message(&mut self, message: &Message, _: DemoTick, _: &ParserState) {
        if let Message::ServerInfo(info) = message {
            if info.interval_per_tick.is_finite() && info.interval_per_tick > 0.0 {
                *self.0.borrow_mut() = Some(f64::from(info.interval_per_tick));
            }
        }
    }
    fn into_output(self, _: &ParserState) {}
}
fn main() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 2 {
        bail!("input demo and new private manifest path required");
    }
    if fs::metadata(&args[0])?.len() > 512 * 1024 * 1024 {
        bail!("demo exceeds size limit");
    }
    let bytes = fs::read(&args[0])?;
    let demo = Demo::new(&bytes);
    let mut stream = demo.get_stream();
    let header = Header::read(&mut stream)?;
    let interval = Rc::new(RefCell::new(None));
    let mut handler = DemoHandler::with_analyser(Clock(interval.clone()));
    handler.handle_header(&header);
    let mut packets = RawPacketStream::new(stream);
    while let Some(packet) = packets.next(&handler.state_handler)? {
        handler.handle_packet(packet)?;
    }
    let fallback = f64::from(header.duration) / f64::from(header.ticks.max(1));
    let manifest = json!({"source":{"sha256":format!("{:x}",Sha256::digest(&bytes)),
        "map":header.map,"interval_per_tick":interval.borrow().unwrap_or(fallback)}});
    use std::os::unix::fs::OpenOptionsExt;
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&args[1])?;
    serde_json::to_writer(&mut output, &manifest)?;
    output.write_all(b"\n")?;
    output.sync_all()?;
    Ok(())
}
