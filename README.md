# tf2-demo-extractor

Command-line tools that pull data out of Team Fortress 2 demo files (`.dem`):

| Command | What you get |
|---|---|
| `tf2-extract` | Each player's voice chat, one audio file per transmission, with timings |
| `tf2-chat` | Text chat |
| `tf2-gameplay` | Kills, captures, rounds, class changes, Übers, rocket and sticky jumps, and more |
| `tf2-sounds` | Every game sound the demo played |

They read the demo file directly. You don't need the game or a GPU, and nothing is sent over
the network. The code for reading demos comes from [demostf's parser](https://codeberg.org/demostf/parser).

## Install

You need Linux or macOS and [Rust](https://rustup.rs) 1.91 or later.

```bash
git clone https://github.com/ip2k-lab/tf2-demo-extractor
cd tf2-demo-extractor
cargo build --release --locked
```

The programs are then in `target/release/`.

Voice is saved as the original Opus audio, without re-encoding. To get WAV files and a combined
mix as well, install libopus (`apt install libopus-dev` or `brew install opus`) and build with:

```bash
cargo build --release --locked --features wav
```

## Use

```bash
# Voice from one demo
tf2-extract --out voice match.dem

# Voice from a folder of demos, as WAV
tf2-extract --audio wav --recursive --out voices demos/

# Text chat, gameplay events and sounds
tf2-chat --output chat.json match.dem
tf2-gameplay --output events.json match.dem
tf2-sounds extract --output sounds.jsonl match.dem
```

Outputs must not exist yet: the tools never overwrite a file. Add `--allow-truncated` to
`tf2-chat`, `tf2-gameplay` or `tf2-sounds extract` for a demo that was cut off, for example by a
server crash. Every command has `--help`.

`tf2-extract` writes `manifest.json` next to the audio. It lists every transmission with the
speaker, start and end time in milliseconds, and how certain the speaker's identity is.

### Advanced

- `tf2-order` and `tf2-order-batch` record the exact order in which voice, chat and events appear
  in a demo. See [ORDERING.md](ORDERING.md).
- `schema/` has JSON Schemas for the sound and raw-event files.
- `tools/` has Python scripts that check and compress `tf2-gameplay --private-complete-events` output,
  and match it to `tf2-order` output.

## Limits

- Demos can be up to 512 MiB (`tf2-sounds` has no limit).
- A demo only has voice if it was recorded with it. Many SourceTV demos have no voice or no chat.
- Voice timing comes from when packets arrived, so it can be slightly later than the moment
  someone spoke.

## Privacy

The output contains real people's voices, names, Steam IDs and messages. Think about consent and
your local law before you publish any of it. `manifest.json` also records the full path of the demo
file, which can include your username.

## Development

```bash
cargo test --locked
cargo test --locked --features wav   # needs libopus
```

Decoded WAV samples can differ slightly between libopus versions and processors. The tests compare the
exact audio only on x86-64 with libopus 1.3.1, which CI uses.

The tests build their own demos, apart from a few short sound messages from public demos
(see [NOTICE](NOTICE)). The repository contains no player voices, names or chat.

## Licence

[MIT](LICENSE). See [NOTICE](NOTICE) for third-party material.

Team Fortress 2 is a trademark of Valve Corporation. This project is not affiliated with Valve.
