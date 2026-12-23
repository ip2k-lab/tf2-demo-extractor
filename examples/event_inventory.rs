//! Aggregate event kinds only; never prints player data.
use anyhow::Result;
use bitbuffer::BitRead;
use std::{cell::RefCell, collections::BTreeMap, rc::Rc};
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
struct Counter(Rc<RefCell<BTreeMap<String, u64>>>);
impl MessageHandler for Counter {
    type Output = ();
    fn does_handle(_: MessageType) -> bool {
        true
    }
    fn handle_message(&mut self, m: &Message, _: DemoTick, _: &ParserState) {
        if let Message::GameEvent(e) = m {
            let debug = format!("{:?}", e.event);
            let name = debug.split(['(', '{', ' ']).next().unwrap_or("Unknown");
            *self.0.borrow_mut().entry(name.to_owned()).or_default() += 1;
        }
    }
    fn into_output(self, _: &ParserState) {}
}
fn main() -> Result<()> {
    let data = std::fs::read(std::env::args().nth(1).expect("demo path"))?;
    let demo = Demo::new(&data);
    let mut stream = demo.get_stream();
    let header = Header::read(&mut stream)?;
    let state = Rc::new(RefCell::new(BTreeMap::new()));
    let mut h = DemoHandler::parse_all_with_analyser(Counter(state.clone()));
    h.handle_header(&header);
    let mut packets = RawPacketStream::new(stream);
    while let Some(p) = packets.next(&h.state_handler)? {
        h.handle_packet(p)?;
    }
    drop(h);
    println!("{}", serde_json::to_string(&*state.borrow())?);
    Ok(())
}
