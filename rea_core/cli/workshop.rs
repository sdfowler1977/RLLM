//! The workshop CLI family: one `rea workshop` command over the six
//! workshop lane tools. The subcommand selects the tool (workshop_start,
//! workshop_resume, workshop_status, workshop_ingest_capture,
//! workshop_stop, workshop_list_blueprints); invoke.rs maps it and strips
//! the selector so the tool's additionalProperties:false schema sees only
//! its own fields. The same engine sits behind the MCP dispatcher and this
//! table; a workshop run never executes a generated harness tool against a
//! live device.
use super::{Arg, Bind, Command, Dest, Kind, Opt};

pub static COMMANDS: &[Command] = &[Command {
    name: "workshop",
    description: "Open, resume, inspect and stop persistent workshop runs",
    help: "rea workshop — Open, resume, inspect and stop persistent workshop runs

Usage: rea workshop <start|resume|status|ingest-capture|stop|blueprints> [options]

Subcommands:
  start            Open one workshop run for a device class
  resume           Resume one run and iterate its audit rounds
  status           Read-only status of one run
  ingest-capture   Sanitize one capture and store it as the run's fixture
  stop             Stop one run at the end of its current step
  blueprints       List the published blueprint library

Options:
  --class-slug <string>                Class slug for workshop start
  --goal <string>                      Goal text for workshop start
  --run-id <string>                    Run id for resume, status, ingest-capture and stop
  --expected-revision <number>         Refuse a stale resume when the revision differs
  --expected-state-digest <string>     Refuse a stale resume when the state digest differs
  --capture <string>                   Capture text for ingest-capture
  --live-target <string>               Optional live target named for the round's control predictions
  --query <string>                     Substring filter on the class slug for blueprints

Custom Global Options:
  --timings  Write measured command timing to stderr.

Global Options:
  --filter-output <keys>                      Filter output by key paths (e.g. foo,bar.baz,a[0,3])
  --format <toon|json|yaml|md|jsonl|csv|tsv>  Output format
  --full-output                               Show full output envelope
  --help                                      Show help
  --json                                      Shorthand for --format json
  --llms, --llms-full                         Print LLM-readable manifest
  --schema                                    Show JSON Schema for command
  --token-count                               Print token count of output (instead of output)
  --token-limit <n>                           Limit output to n tokens
  --token-offset <n>                          Skip first n tokens of output",
    schema: concat!(
        "{\"options\":{\"type\":\"object\",\"properties\":{",
        "\"classSlug\":{\"description\":\"Class slug for workshop start\",\"type\":\"string\",\"minLength\":1},",
        "\"goal\":{\"description\":\"Goal text for workshop start\",\"type\":\"string\"},",
        "\"runId\":{\"description\":\"Run id for resume, status, ingest-capture and stop\",\"type\":\"string\",\"minLength\":1},",
        "\"expectedRevision\":{\"description\":\"Refuse a stale resume when the revision differs\",\"type\":\"integer\",\"minimum\":0},",
        "\"expectedStateDigest\":{\"description\":\"Refuse a stale resume when the state digest differs\",\"type\":\"string\"},",
        "\"capture\":{\"description\":\"Capture text for ingest-capture\",\"type\":\"string\",\"minLength\":1},",
        "\"liveTarget\":{\"description\":\"Optional live target named for the round's control predictions\",\"type\":\"string\"},",
        "\"query\":{\"description\":\"Substring filter on the class slug for blueprints\",\"type\":\"string\"}",
        "},\"additionalProperties\":false},",
        "\"globals\":{\"type\":\"object\",\"properties\":{\"timings\":{\"default\":false,\"description\":\"Write measured command timing to stderr.\",\"type\":\"boolean\"}},\"required\":[\"timings\"],\"additionalProperties\":false}}",
    ),
    operation: "workshop",
    session: None,
    args: &[Arg {
        key: "subcommand",
        kind: Kind::Enum,
        required: true,
        values: &["start", "resume", "status", "ingest-capture", "stop", "blueprints"],
    }],
    options: &[
        Opt { key: "classSlug", flag: "class-slug", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "goal", flag: "goal", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "runId", flag: "run-id", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "expectedRevision", flag: "expected-revision", kind: Kind::Number, default_json: None, alias: None, values: &[] },
        Opt { key: "expectedStateDigest", flag: "expected-state-digest", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "capture", flag: "capture", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "liveTarget", flag: "live-target", kind: Kind::String, default_json: None, alias: None, values: &[] },
        Opt { key: "query", flag: "query", kind: Kind::String, default_json: None, alias: None, values: &[] },
    ],
    bindings: &[
        Bind { cli: "subcommand", field: "subcommand", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
        Bind { cli: "classSlug", field: "class_slug", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "goal", field: "goal", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "runId", field: "run_id", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "expectedRevision", field: "expected_revision", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "expectedStateDigest", field: "expected_state_digest", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "capture", field: "capture", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "liveTarget", field: "live_target", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        Bind { cli: "query", field: "query", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
    ],
}];