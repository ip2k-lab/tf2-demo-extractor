# Changelog

## Unreleased

- First public version.
- `tf2-order`: chat from a server log is placed by the recording's own ticks. The signon packets at the start of a SourceTV demo carry the server's tick, which is often higher than any tick in the recording, and every line below it was put at the very start in the order of its ID. Lines of the same second now also keep the order of the log. Voice, events and chat captured in the demo do not move.
