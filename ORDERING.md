# Source order witnesses

`tf2-order` replays one original demo without decoding audio. It emits a new,
create-only JSON file after validating the exact demo hash and every supplied
sidecar's source identity. The scanner enumerates original outer commands and
all parsed, non-NOP messages in each command before dispatch: both coordinates
are one-based. Each coordinate also records the enclosing command's start and
end bit offsets in the original demo. This includes string-table messages, which the parser's analyzer
callback does not deliver. The optional frame index is zero-based within a
voice wrapper. Demo ticks are original packet ticks; they can regress and are
never used to sort the witnesses.

A voice witness anchors to the first native reference with a positive frame
sample count. It identifies packet arrival, not the acoustic start of speech.
The original manifest remains authoritative for voice timing uncertainty, and
no absolute or relative clock is synthesized here. A condition-derived gameplay
row identifies the observed source message, not the unobserved onset of the
condition. Rows sharing a message are ordered by known voice frame index and then
by family and stable source ID; `tie_ordinal` exposes the deterministic order
within that message and is not a claim about physical chronology. Separate
families that refer to one message remain separate witnesses. A consumer may
collapse a related fact only under an independently verified equivalence and
participant policy.

Example shape (hash values and IDs abbreviated for illustration):

```json
{
  "schema_version": 1,
  "demo_sha256": "<sha256>",
  "order_extractor_sha256": "<sha256 of executing binary>",
  "completeness": "complete",
  "last_certain_tick": null,
  "order_basis": "parsed_command_message_frame_then_deterministic_family_id_v1",
  "coordinate_basis": "one_based_outer_command_and_non_nop_message_vector",
  "same_message_tie_basis": "deterministic_frame_then_family_and_id_not_physical_chronology",
  "inputs": {
    "voice": {"sha256": "<exact manifest bytes>", "revision": "<extractor version>", "count": 1},
    "gameplay": {"missing": true},
    "native": {"missing": true},
    "chat": {"sha256": "<exact sidecar bytes>", "revision": "<parser revision>", "count": 0}
  },
  "entries": [
    {"family": "voice", "id": "t000001", "coordinate": {"packet_index": 3, "message_index": 2, "demo_tick": 40, "packet_start_bit": 1000, "packet_end_bit": 1400}, "frame_index": 0, "basis": "packet_arrival_not_speech_onset", "source_event_order": 1, "tie_ordinal": 1}
  ]
}
```

Counts include every source witness. An absent family is different from a
supplied, verified sidecar with zero rows. A program that uses the witnesses
should check that each supplied file still has the recorded SHA-256 and that
every ID it uses has exactly one witness. The witnesses prove where a row came
from in the demo. They do not prove who a participant was, what an event means
or what the audio contains, and a sidecar's own hash does not authenticate it.

Chat that came from a server log instead of the demo is the exception. Its IDs
are the SHA-256 of `<demo-sha256>:chat:hlstats_log:<source_ordinal>`. Those rows
have no message in the demo, so each is placed by its estimated tick, with the
basis `server_log_wall_clock_estimate`. No tool in this repository writes such a
file. The rules are:

- Signon packets do not count. They hold the server state at the start of the
  recording, and their tick is the server's own, often higher than any tick in
  the demo. The recording's ticks start again near zero after them.
- A row goes after the last recorded message at or before its tick, and after
  every other row of that message. A message with a wild high tick is passed
  over.
- A row earlier than every recorded message goes after the last signon message.
- If the ticks start again during the recording, the last run of ticks counts:
  the one the demo ends on.
- Rows placed at one message keep the order of the log (`source_ordinal`), not
  the order of their IDs.

`--allow-truncated` admits a certain prefix only at true end of input, after at
least one complete outer command: the input ends at a command boundary without
Stop, or inside the final command's header or declared payload (any command
kind). A whole command that fails to parse stays an error, whether or not more
data follows, and so does a final command declaring more than 4 MiB past the
end of input. The states x events table is in `src/bin/shared/prefix.rs`,
shared by every producer. `last_certain_tick` is that last complete command's
tick, not the largest observed tick. Voice `source.incomplete` and
native/chat completeness must agree; present native/chat prefixes must also
agree on the terminal tick. Gameplay without an attested prefix is not accepted
for a truncated input. Malformed data, missing coordinate/identity, inconsistent
sidecar or pre-existing output fails closed. Atomic publication uses a private
staged file and refuses to replace an existing output. An error after linking
but before directory synchronization can leave a file, so a consumer must
require successful process exit and its trusted receipt, not file existence.

Single demo:

```
tf2-order /absolute/demo.dem --expected-sha256 <demo-sha256> \
  --manifest /absolute/manifest.json --gameplay /absolute/gameplay.json \
  --native /absolute/native.json --chat /absolute/chat.json \
  --output /absolute/new-order.json
```

`--gameplay` takes the output of `tf2-gameplay --include-condition-rises`, which
needs a SHA-256 as `--parser-revision` (use the SHA-256 of the `tf2-gameplay`
program). `--native` takes the output of `tf2-gameplay --player-events-output`.

Only available families should be supplied; pass `--allow-truncated` only when
prefix recovery is intended. `tf2-order-batch --jobs /absolute/jobs.json
--output /absolute/new-batch-directory` processes serially, reserving a new
private directory atomically. Jobs are a JSON array of objects with `sha256`,
absolute `demo`, optional absolute `manifest`, `gameplay`, `native`, `chat`,
and optional boolean `allow_truncated`. The completed `batch.json` binds the
exact job-file bytes and each completed witness digest. A failure stops the
batch and leaves it unsealed; use a new output directory for a fresh run. The
caller owns cleanup of its unsealed directory and any killed-run stage files.

## Sound sidecar

`tf2-sounds extract /absolute/demo.dem --output /absolute/new-sounds.jsonl`
writes the private `tf2-private-sounds-v1` stream
(`schema/private-sounds-v1.schema.json`). Each decoded svc_Sounds entry has
the same coordinate as the witnesses above: the one-based outer command and
non-empty message index, plus that command's bit interval. It also has the
message's own bit interval and its one-based position among the message's
sounds. `source_ordinal` is the source order. The sidecar is not yet a
`tf2-order` family. A sound's `delay_ms` is the server's requested offset from
message arrival. It is never folded into a clock. The output is create-only
and mode 0600, and a message that does not consume its declared bits exactly
fails the run with no output. `--allow-truncated` accepts input that ends
without a stop command or inside its final command, and records the last
complete command's tick.
