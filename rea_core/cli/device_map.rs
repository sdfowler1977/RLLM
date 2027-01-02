#![allow(dead_code)]
use super::{Arg, Bind, Command, Dest, Kind, Opt};

// The IoT device mapping commands. Each one names the MCP tool it calls as
// its operation, so the CLI and the tool surface answer from one
// implementation. REA maps and plans; the agent connects and sends any
// command.

const PLAN_HELP: &str = "\
rea plan-iot-access — Plan how to reach one device for one goal.

The plan is built from the device's saved map: the ordered steps, the
protocol, the ports, the auth, the verification checks, the ranked
alternatives with the reason for every score and every exclusion, and the
notes reference with its citations. When a saved plan answers the same
device, goal and constraints, it is returned without probing again.

A device with no saved map is refused by name unless an address is given
with --probe, which runs the bounded port probe and saves the map first.
--refresh probes again and rebuilds the plan from the new observations.

REA plans; the agent connects. No step is performed here.

Usage: rea plan-iot-access <device> <goal> [options]

Arguments:
  device  Device name from the device map store
  goal    What the agent wants to do with the device

Options:
  --address <value>            Address to probe when the map holds none
  --kind <value>               Device class recorded on the map
  --ports <value>              Port to probe; repeat the flag for more than one
  --transport <value>          Restrict the plan to one transport, e.g. tcp
  --require-secure             Exclude options not recorded as secured
  --no-pairing-prompt-allowed  Exclude options that ask a human to pair
  --probe                      Probe the address and save the map first
  --refresh                    Probe again and rebuild the plan
";

const PLAN_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device name from the device map store\",\"type\":\"string\",\"minLength\":1},\"goal\":{\"description\":\"What the agent wants to do with the device\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"device\",\"goal\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"address\":{\"description\":\"Address to probe when the map holds none\",\"type\":\"string\"},\"kind\":{\"description\":\"Device class recorded on the map\",\"type\":\"string\"},\"ports\":{\"description\":\"Port to probe; repeat the flag for more than one\",\"type\":\"array\",\"items\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535}},\"transport\":{\"description\":\"Restrict the plan to one transport\",\"type\":\"string\"},\"requireSecure\":{\"description\":\"Exclude options not recorded as secured\",\"type\":\"boolean\"},\"pairingPromptAllowed\":{\"description\":\"Whether an option that asks a human to pair is still allowed\",\"type\":\"boolean\"},\"probe\":{\"description\":\"Probe the address and save the map first\",\"type\":\"boolean\"},\"refresh\":{\"description\":\"Probe again and rebuild the plan\",\"type\":\"boolean\"}},\"additionalProperties\":false}}";

const READ_MAP_HELP: &str = "\
rea read-device-map — Read one saved device map.

The map carries the address, the evidence, the protocols, the ports with
their state, banner and TLS facts, the auth method and how it was obtained,
the commands recorded as data, the verification checks, the prior art and
the probe runs, with the format and revision it was written under.

Usage: rea read-device-map <device> [options]

Arguments:
  device  Device name from the device map store
";

const READ_MAP_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device name from the device map store\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"device\"],\"additionalProperties\":false}}";

const LIST_MAPS_HELP: &str = "\
rea list-device-maps — List the devices with a saved map.

Each row carries the device, its kind, its address, when it was last
updated and when it was last verified. A map that cannot be read is named
rather than dropped silently.

Usage: rea list-device-maps [options]
";

const LIST_MAPS_SCHEMA: &str = "{\"options\":{\"type\":\"object\",\"properties\":{},\"additionalProperties\":false}}";

const PROBE_HELP: &str = "\
rea probe-device-ports — Probe one address on the ports the caller names.

The probe connects, reads what the service sends first, offers a TLS client
hello, and captures the certificate a TLS service presents including the
SHA-256 digest of its DER bytes. It sends no request that changes the device
and keeps no connection open. Every probe is bounded by a port ceiling, a
connect timeout and a handshake deadline.

Naming a device records the observations into that device's map and
refreshes the network map; naming none returns the observations only.

Usage: rea probe-device-ports <host> [options]

Arguments:
  host  Address of the device to probe

Options:
  --device <value>             Record the observations into this device's map
  --kind <value>               Device class recorded on the map
  --port <value>               One port to probe
  --ports <value>              Port to probe; repeat the flag for more than one
  --timeoutMs <value>          Connect timeout in milliseconds (default: 400)
  --maxPorts <value>           Port count ceiling for one call (default: 16)
  --no-capture-certificate     Do not capture a TLS certificate
";

const PROBE_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"host\":{\"description\":\"Address of the device to probe\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"host\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Record the observations into this device's map\",\"type\":\"string\"},\"kind\":{\"description\":\"Device class recorded on the map\",\"type\":\"string\"},\"port\":{\"description\":\"One port to probe\",\"type\":\"integer\",\"minimum\":1,\"maximum\":65535},\"ports\":{\"description\":\"Port to probe; repeat the flag for more than one\",\"type\":\"array\",\"items\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":65535}},\"timeoutMs\":{\"description\":\"Connect timeout in milliseconds\",\"type\":\"integer\",\"minimum\":1,\"maximum\":5000},\"maxPorts\":{\"description\":\"Port count ceiling for one call\",\"type\":\"integer\",\"minimum\":1,\"maximum\":16},\"captureCertificate\":{\"description\":\"Capture the certificate a TLS service presents\",\"type\":\"boolean\"}},\"additionalProperties\":false}}";

const NETWORK_HELP: &str = "\
rea network-map — Read the network map merged from the per-device maps.

Each row carries the device, its address, its kind, its access method and
when it was last verified. The merge reads the per-device maps, so a device
is in the network map the moment its map is saved. Narrow the listing by
class or by access method.

Usage: rea network-map [options]

Options:
  --kind <value>           Only devices of this class
  --accessMethod <value>   Only devices whose access method, protocol or auth method is this
";

const NETWORK_SCHEMA: &str = "{\"options\":{\"type\":\"object\",\"properties\":{\"kind\":{\"description\":\"Only devices of this class\",\"type\":\"string\"},\"accessMethod\":{\"description\":\"Only devices whose access method, protocol or auth method is this\",\"type\":\"string\"}},\"additionalProperties\":false}}";

const RECORD_PRIOR_ART_HELP: &str = "\
rea record-prior-art — Record the prior art for one device class.

Three independent sources are the point of a prior-art record: each names
where it was read, when it was read, the digest of the bytes it served and
the licence class it declares. A record that cannot be cited is refused
unless --allow-uncitable is given, in which case it is kept as a draft the
plan will not cite.

Naming a device copies the sources onto that device's map, so the map states
its own provenance.

Usage: rea record-prior-art <class> --sources <json> [options]

Arguments:
  class  Device class the prior art is for

Options:
  --sources <json>            Array of sources, each with title, link, fetched_at, digest, license and kind
  --className <value>         Human name of the device class
  --device <value>            Copy the sources onto this device's map
  --replace                   Replace the record instead of merging into it
  --allowUncitable            Keep a record that cannot be cited as a draft
";

const RECORD_PRIOR_ART_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"class\":{\"description\":\"Device class the prior art is for\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"class\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"sources\":{\"description\":\"Array of sources, each with title, link, fetched_at, digest, license and kind\",\"type\":\"array\",\"items\":{\"type\":\"object\"}},\"className\":{\"description\":\"Human name of the device class\",\"type\":\"string\"},\"device\":{\"description\":\"Copy the sources onto this device's map\",\"type\":\"string\"},\"replace\":{\"description\":\"Replace the record instead of merging into it\",\"type\":\"boolean\"},\"allowUncitable\":{\"description\":\"Keep a record that cannot be cited as a draft\",\"type\":\"boolean\"}},\"additionalProperties\":false}}";

const READ_PRIOR_ART_HELP: &str = "\
rea read-prior-art — Read the prior art on record for a device class.

Usage: rea read-prior-art [options]

Options:
  --class <value>    Device class to read
  --device <value>   Read the class of this device and list what its map cites
";

const READ_PRIOR_ART_SCHEMA: &str = "{\"options\":{\"type\":\"object\",\"properties\":{\"class\":{\"description\":\"Device class to read\",\"type\":\"string\"},\"device\":{\"description\":\"Read the class of this device and list what its map cites\",\"type\":\"string\"}},\"additionalProperties\":false}}";

const RECORD_NOTE_HELP: &str = "\
rea record-how-to-note — Record what was done to reach one goal on one device.

The note carries the steps in order, the traps, the auth steps and, as data,
the command that worked and the checks that verify it. The citations come
from the class's prior-art record; a note that cites nothing is refused
unless --allowUncited is given. The commands and checks the note records are
written into the device map, so the map and the note cannot drift apart.

Usage: rea record-how-to-note <device> [options]

Arguments:
  device  Device name from the device map store

Options:
  --goal <value>            What the note reaches
  --steps <value>           One step; repeat the flag for each step in order
  --gotchas <value>         One trap; repeat the flag for each
  --citations <value>       One citation; repeat the flag for each
  --commands <json>         Array of commands, each with name and wire_form
  --verification <json>     Array of checks, each with name and check
  --goalReached             The goal was observed to work
  --allowUncited            Keep a note that cites nothing
";

const RECORD_NOTE_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device name from the device map store\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"device\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"goal\":{\"description\":\"What the note reaches\",\"type\":\"string\"},\"steps\":{\"description\":\"One step; repeat the flag for each step in order\",\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"gotchas\":{\"description\":\"One trap; repeat the flag for each\",\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"citations\":{\"description\":\"One citation; repeat the flag for each\",\"type\":\"array\",\"items\":{\"type\":\"string\"}},\"commands\":{\"description\":\"Array of commands, each with name and wire_form\",\"type\":\"array\",\"items\":{\"type\":\"object\"}},\"verification\":{\"description\":\"Array of checks, each with name and check\",\"type\":\"array\",\"items\":{\"type\":\"object\"}},\"goalReached\":{\"description\":\"The goal was observed to work\",\"type\":\"boolean\"},\"allowUncited\":{\"description\":\"Keep a note that cites nothing\",\"type\":\"boolean\"}},\"additionalProperties\":false}}";

const READ_NOTES_HELP: &str = "\
rea read-how-to-notes — Read the how-to notes on file for one device.

Usage: rea read-how-to-notes <device> [options]

Arguments:
  device  Device name from the device map store

Options:
  --goal <value>   Only the note for this goal
";

const READ_NOTES_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device name from the device map store\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"device\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"goal\":{\"description\":\"Only the note for this goal\",\"type\":\"string\"}},\"additionalProperties\":false}}";

const REPORT_HELP: &str = "\
rea report-unmapped-device — Write the report for a device REA cannot map.

The report is built from the observations the device map recorded: the
fingerprint (addresses, open and closed ports, banners, certificate facts,
advertised services, vendor ids, with every part nobody recorded named as
not recorded), each probe run with the reason it did not settle the access,
the prior art found for the class, and the next probes to try. No probe runs
and nothing is sent to the device.

The report is written under the map store beside the per-device maps and
returned whole. The outer loop reads it and a lane builds the missing
capability into REA as native Rust.

Usage: rea report-unmapped-device <device> [options]

Arguments:
  device  Device name from the device map store

Options:
  --reason <value>   What the caller saw that the probes did not settle
";

const REPORT_SCHEMA: &str = "{\"args\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device name from the device map store\",\"type\":\"string\",\"minLength\":1}},\"required\":[\"device\"],\"additionalProperties\":false},\"options\":{\"type\":\"object\",\"properties\":{\"reason\":{\"description\":\"What the caller saw that the probes did not settle\",\"type\":\"string\"}},\"additionalProperties\":false}}";

const ROW_HELP: &str = "\
rea unmapped-report-to-row — Emit the ledger row a report asks for.

The row carries an id from the device class, a source naming the report and
its digest, the promised capability, the acceptance that a fixture of the
class maps, and the evidence. The row is written beside the report and
returned; REA never edits the closure ledger, the outer loop reads the row.

Usage: rea unmapped-report-to-row [options]

Options:
  --device <value>   Device whose saved report to turn into a row
  --report <value>   Path of the report file to turn into a row
";

const ROW_SCHEMA: &str = "{\"options\":{\"type\":\"object\",\"properties\":{\"device\":{\"description\":\"Device whose saved report to turn into a row\",\"type\":\"string\"},\"report\":{\"description\":\"Path of the report file to turn into a row\",\"type\":\"string\"}},\"additionalProperties\":false}}";

pub static COMMANDS: &[Command] = &[
    Command {
        name: "plan-iot-access",
        description: "Plan how to reach one device for one goal from its saved map: ordered steps, protocol, ports, auth, verification checks, ranked alternatives with their reasons, and the notes reference. Reuses a saved plan without probing again; probes first when asked.",
        help: PLAN_HELP,
        schema: PLAN_SCHEMA,
        operation: "plan_iot_access",
        session: None,
        args: &[
            Arg { key: "device", kind: Kind::String, required: true, values: &[] },
            Arg { key: "goal", kind: Kind::String, required: true, values: &[] },
        ],
        options: &[
            Opt { key: "address", flag: "address", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "kind", flag: "kind", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "ports", flag: "ports", kind: Kind::NumberArray, default_json: None, alias: None, values: &[] },
            Opt { key: "transport", flag: "transport", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "requireSecure", flag: "require-secure", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "pairingPromptAllowed", flag: "pairing-prompt-allowed", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "probe", flag: "probe", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "refresh", flag: "refresh", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "goal", field: "goal", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "address", field: "address", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "kind", field: "kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "ports", field: "ports", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "transport", field: "transport", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "requireSecure", field: "require_secure", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "pairingPromptAllowed", field: "pairing_prompt_allowed", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "probe", field: "probe", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "refresh", field: "refresh", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "read-device-map",
        description: "Read one saved device map: address, evidence, protocols, ports with state, banner and TLS facts, auth, commands recorded as data, verification checks, prior art and probe runs.",
        help: READ_MAP_HELP,
        schema: READ_MAP_SCHEMA,
        operation: "read_device_map",
        session: None,
        args: &[Arg { key: "device", kind: Kind::String, required: true, values: &[] }],
        options: &[],
        bindings: &[Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true }],
    },
    Command {
        name: "list-device-maps",
        description: "List the devices with a saved map, with the kind, address, last update and last verification of each, and any map that could not be read.",
        help: LIST_MAPS_HELP,
        schema: LIST_MAPS_SCHEMA,
        operation: "list_device_maps",
        session: None,
        args: &[],
        options: &[],
        bindings: &[],
    },
    Command {
        name: "probe-device-ports",
        description: "Probe one address on the ports the caller names: connection state, banner, TLS hello answer and the certificate a TLS service presents with the SHA-256 digest of its DER bytes. Records the observations into a named device's map.",
        help: PROBE_HELP,
        schema: PROBE_SCHEMA,
        operation: "probe_device_ports",
        session: None,
        args: &[Arg { key: "host", kind: Kind::String, required: true, values: &[] }],
        options: &[
            Opt { key: "device", flag: "device", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "kind", flag: "kind", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "port", flag: "port", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "ports", flag: "ports", kind: Kind::NumberArray, default_json: None, alias: None, values: &[] },
            Opt { key: "timeoutMs", flag: "timeout-ms", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "maxPorts", flag: "max-ports", kind: Kind::Number, default_json: None, alias: None, values: &[] },
            Opt { key: "captureCertificate", flag: "capture-certificate", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "host", field: "host", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "kind", field: "kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "port", field: "port", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "ports", field: "ports", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "timeoutMs", field: "timeout_ms", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "maxPorts", field: "max_ports", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "captureCertificate", field: "capture_certificate", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "network-map",
        description: "Read the network map merged from the per-device maps, with one row per device carrying its address, kind, access method and last verification. Narrow by class or by access method.",
        help: NETWORK_HELP,
        schema: NETWORK_SCHEMA,
        operation: "read_network_map",
        session: None,
        args: &[],
        options: &[
            Opt { key: "kind", flag: "kind", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "accessMethod", flag: "access-method", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "kind", field: "kind", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "accessMethod", field: "access_method", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "record-prior-art",
        description: "Record the prior art for one device class: three independent sources with the place read, the moment read, the digest of the bytes and the licence class each declares, and cite them on a named device's map.",
        help: RECORD_PRIOR_ART_HELP,
        schema: RECORD_PRIOR_ART_SCHEMA,
        operation: "record_prior_art",
        session: None,
        args: &[Arg { key: "class", kind: Kind::String, required: true, values: &[] }],
        options: &[
            Opt { key: "sources", flag: "sources", kind: Kind::Json, default_json: None, alias: None, values: &[] },
            Opt { key: "className", flag: "class-name", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "device", flag: "device", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "replace", flag: "replace", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "allowUncitable", flag: "allow-uncitable", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "class", field: "class", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "sources", field: "sources", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "className", field: "class_name", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "replace", field: "replace", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "allowUncitable", field: "allow_uncitable", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "read-prior-art",
        description: "Read the prior art on record for a device class: the sources, their digests and licence classes, whether the record is citable, and what a named device's map cites.",
        help: READ_PRIOR_ART_HELP,
        schema: READ_PRIOR_ART_SCHEMA,
        operation: "read_prior_art",
        session: None,
        args: &[],
        options: &[
            Opt { key: "class", flag: "class", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "device", flag: "device", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "class", field: "class", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "record-how-to-note",
        description: "Record what was done to reach one goal on one device: the steps in order, the traps, the auth steps, the command that worked as data, the checks that verify it, and the citations of the class prior art it was built on.",
        help: RECORD_NOTE_HELP,
        schema: RECORD_NOTE_SCHEMA,
        operation: "record_how_to_note",
        session: None,
        args: &[Arg { key: "device", kind: Kind::String, required: true, values: &[] }],
        options: &[
            Opt { key: "goal", flag: "goal", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "steps", flag: "steps", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "gotchas", flag: "gotchas", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "citations", flag: "citations", kind: Kind::StringArray, default_json: None, alias: None, values: &[] },
            Opt { key: "commands", flag: "commands", kind: Kind::Json, default_json: None, alias: None, values: &[] },
            Opt { key: "verification", flag: "verification", kind: Kind::Json, default_json: None, alias: None, values: &[] },
            Opt { key: "goalReached", flag: "goal-reached", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
            Opt { key: "allowUncited", flag: "allow-uncited", kind: Kind::Boolean, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "goal", field: "goal", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "steps", field: "steps", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "gotchas", field: "gotchas", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "citations", field: "citations", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "commands", field: "commands", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "verification", field: "verification", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "goalReached", field: "goal_reached", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "allowUncited", field: "allow_uncited", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "read-how-to-notes",
        description: "Read the how-to notes on file for one device: the steps, traps, commands, checks and citations recorded for each goal, optionally narrowed to one goal.",
        help: READ_NOTES_HELP,
        schema: READ_NOTES_SCHEMA,
        operation: "read_how_to_notes",
        session: None,
        args: &[Arg { key: "device", kind: Kind::String, required: true, values: &[] }],
        options: &[Opt { key: "goal", flag: "goal", kind: Kind::String, default_json: None, alias: None, values: &[] }],
        bindings: &[
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "goal", field: "goal", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "report-unmapped-device",
        description: "Write the unmapped-device report for a device REA cannot map: the fingerprint the probes recovered, every probe tried with the reason it did not settle the access, the prior art found and the next probes to try. Derived from the saved map; runs no probe.",
        help: REPORT_HELP,
        schema: REPORT_SCHEMA,
        operation: "report_unmapped_device",
        session: None,
        args: &[Arg { key: "device", kind: Kind::String, required: true, values: &[] }],
        options: &[Opt { key: "reason", flag: "reason", kind: Kind::String, default_json: None, alias: None, values: &[] }],
        bindings: &[
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: true },
            Bind { cli: "reason", field: "reason", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
    Command {
        name: "unmapped-report-to-row",
        description: "Turn an unmapped-device report into a suggested closure-ledger row: the id comes from the device class, the source names the report and its digest, and the acceptance says what mapping the fixture proves. REA never edits the ledger.",
        help: ROW_HELP,
        schema: ROW_SCHEMA,
        operation: "unmapped_report_to_row",
        session: None,
        args: &[],
        options: &[
            Opt { key: "device", flag: "device", kind: Kind::String, default_json: None, alias: None, values: &[] },
            Opt { key: "report", flag: "report", kind: Kind::String, default_json: None, alias: None, values: &[] },
        ],
        bindings: &[
            Bind { cli: "device", field: "device", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
            Bind { cli: "report", field: "report", dest: Dest::Operation, selector: None, alternative: None, alt_prefix: "", required: false },
        ],
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Json::{Arr, Bool, Num};
    use crate::{obj, s};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::MutexGuard;

    /// A private data root for one test, under the project's fixture tree.
    struct FixtureRoot {
        _gate: MutexGuard<'static, ()>,
        path: PathBuf,
    }

    impl FixtureRoot {
        fn new(name: &str) -> FixtureRoot {
            let gate = crate::perf::REA_DATA_DIR_TEST_LOCK
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            let path = crate::root_hygiene::test_fixture_root(&format!("iotmap-cli-{name}"));
            let _ = std::fs::remove_dir_all(&path);
            std::env::set_var("REA_DATA_DIR", &path);
            FixtureRoot { _gate: gate, path }
        }
    }

    impl Drop for FixtureRoot {
        fn drop(&mut self) {
            std::env::remove_var("REA_DATA_DIR");
            let _ = std::fs::remove_dir_all(&self.path);
        }
    }

    fn command(name: &str) -> &'static Command {
        COMMANDS
            .iter()
            .find(|command| command.name == name)
            .unwrap_or_else(|| panic!("{name} is not one of this lane's commands"))
    }

    /// Two access options on two open ports: the secured one asks a human to
    /// pair, the other does not.
    fn save_fixture_hub() {
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-hub")),
            ("kind", s("hub")),
            ("address", s("127.0.0.1")),
            (
                "protocols",
                Arr(vec![
                    obj(vec![
                        ("name", s("pairing-first")),
                        ("port", Num("9000".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(true)),
                        ("pairing_prompt", Bool(true)),
                    ]),
                    obj(vec![
                        ("name", s("no-pairing")),
                        ("port", Num("9001".into())),
                        ("transport", s("tcp")),
                        ("secure", Bool(false)),
                        ("pairing_prompt", Bool(false)),
                    ]),
                ]),
            ),
            (
                "ports",
                Arr(vec![
                    obj(vec![
                        ("port", Num("9000".into())),
                        ("transport", s("tcp")),
                        ("state", s("open")),
                        ("banner", s("")),
                    ]),
                    obj(vec![
                        ("port", Num("9001".into())),
                        ("transport", s("tcp")),
                        ("state", s("open")),
                        ("banner", s("")),
                    ]),
                ]),
            ),
        ]))
        .expect("the fixture map saves");
    }

    #[test]
    fn the_plan_iot_access_command_returns_the_plan_and_a_changed_constraint_changes_it() {
        let _root = FixtureRoot::new("plan");
        save_fixture_hub();
        let mut values = BTreeMap::new();
        values.insert("device".to_owned(), s("fixture-hub"));
        values.insert("goal".to_owned(), s("switch on"));
        let plan = command("plan-iot-access");
        let answer = super::super::invoke::command(plan, &values, &BTreeMap::new())
            .expect("the CLI command answers with the plan");
        assert_eq!(answer.get("format").unwrap().text().unwrap(), "rea-iot-plan");
        assert_eq!(answer.get("device").unwrap().text().unwrap(), "fixture-hub");
        assert_eq!(answer.get("goal").unwrap().text().unwrap(), "switch on");
        assert_eq!(answer.get("feasible").unwrap(), &Bool(true));
        assert_eq!(
            answer.get("protocol").unwrap().text().unwrap(),
            "pairing-first",
            "the unconstrained plan picks the secured option"
        );
        let steps = answer.get("steps").unwrap().array().unwrap();
        assert!(!steps.is_empty(), "the plan carries ordered steps");
        assert!(
            answer.get("alternatives").unwrap().array().unwrap().len() == 2,
            "both options are ranked with their reasons"
        );
        assert!(answer.get("verification").is_ok(), "the plan carries the verification checks");
        assert!(answer.get("notes_ref").is_ok(), "the plan carries the notes reference");
        assert!(answer.get("saved_plan").is_ok(), "the CLI answer names the saved plan file");
        assert_eq!(answer.get("probes_skipped").unwrap(), &Bool(true));

        // The same command under the constraint that forbids a pairing prompt
        // returns a different pick, and says why the other one is out.
        let mut options = BTreeMap::new();
        options.insert("pairingPromptAllowed".to_owned(), Bool(false));
        let constrained = super::super::invoke::command(plan, &values, &options)
            .expect("the constrained CLI command answers");
        assert_eq!(constrained.get("protocol").unwrap().text().unwrap(), "no-pairing");
        let excluded = constrained
            .get("alternatives")
            .unwrap()
            .array()
            .unwrap()
            .iter()
            .find(|option| option.get("protocol").unwrap().text().unwrap() == "pairing-first")
            .cloned()
            .expect("the excluded option is still listed");
        assert_eq!(excluded.get("eligible").unwrap(), &Bool(false));
        assert!(excluded
            .get("excluded_reason")
            .unwrap()
            .text()
            .unwrap()
            .contains("pairing prompt"));
    }

    #[test]
    fn the_read_commands_return_the_saved_map_the_network_map_and_the_notes() {
        let _root = FixtureRoot::new("read");
        save_fixture_hub();
        let mut values = BTreeMap::new();
        values.insert("device".to_owned(), s("fixture-hub"));
        let read = super::super::invoke::command(command("read-device-map"), &values, &BTreeMap::new())
            .expect("read-device-map answers");
        assert_eq!(read.get("found").unwrap(), &Bool(true));
        assert_eq!(read.get("map").unwrap().get("device").unwrap().text().unwrap(), "fixture-hub");
        let listed = super::super::invoke::command(command("list-device-maps"), &BTreeMap::new(), &BTreeMap::new())
            .expect("list-device-maps answers");
        assert_eq!(listed.get("count").unwrap(), &Num("1".to_owned()));
        let network = super::super::invoke::command(command("network-map"), &BTreeMap::new(), &BTreeMap::new())
            .expect("network-map answers");
        assert_eq!(network.get("device_count").unwrap(), &Num("1".to_owned()));
        assert_eq!(
            network.get("devices").unwrap().array().unwrap()[0]
                .get("device")
                .unwrap()
                .text()
                .unwrap(),
            "fixture-hub"
        );
        let notes = super::super::invoke::command(command("read-how-to-notes"), &values, &BTreeMap::new())
            .expect("read-how-to-notes answers");
        assert_eq!(notes.get("note_count").unwrap(), &Num("0".to_owned()));
        let mut prior_options = BTreeMap::new();
        prior_options.insert("class".to_owned(), s("hub"));
        let prior = super::super::invoke::command(command("read-prior-art"), &BTreeMap::new(), &prior_options)
            .expect("read-prior-art answers");
        assert_eq!(prior.get("found").unwrap(), &Bool(false), "no prior art is invented for a class with no record");
    }

    #[test]
    fn the_probe_command_probes_a_loopback_service_and_records_the_named_device() {
        let _root = FixtureRoot::new("probe");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("a loopback listener");
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).expect("a polling listener");
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let serving = std::sync::Arc::clone(&stop);
        let serve = std::thread::spawn(move || {
            use std::io::{Read, Write};
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
            while !serving.load(std::sync::atomic::Ordering::Relaxed) && std::time::Instant::now() < deadline {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\n\r\n");
                        let _ = stream.flush();
                        let mut discard = [0u8; 256];
                        let _ = stream.set_read_timeout(Some(std::time::Duration::from_millis(50)));
                        let _ = stream.read(&mut discard);
                        drop(stream);
                    }
                    Err(ref error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        let mut values = BTreeMap::new();
        values.insert("host".to_owned(), s("127.0.0.1"));
        let mut options = BTreeMap::new();
        options.insert("device".to_owned(), s("fixture-box"));
        options.insert("kind".to_owned(), s("hub"));
        options.insert("ports".to_owned(), Arr(vec![Num(port.to_string())]));
        options.insert("timeoutMs".to_owned(), Num("300".into()));
        let answer = super::super::invoke::command(command("probe-device-ports"), &values, &options)
            .expect("probe-device-ports answers");
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = serve.join();
        assert_eq!(answer.get("recorded").unwrap(), &Bool(true));
        assert_eq!(answer.get("open_count").unwrap(), &Num("1".to_owned()));
        let map = crate::device_map::load("fixture-box").expect("the map loads").expect("the probe saved the map");
        assert_eq!(map.kind, "hub");
        assert_eq!(map.ports.len(), 1);
        assert_eq!(map.ports[0].state, "open");
        assert!(map.ports[0].banner.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(map.probes_run.len(), 1);
    }

    #[test]
    fn the_report_commands_write_the_unmapped_report_and_turn_it_into_a_suggested_row() {
        // The failure loop end to end through the CLI: a device whose port
        // answers a tls handshake with a banner REA cannot name has no access
        // option, so the report command writes the report and the row command
        // turns it into a suggested ledger row. The ledger itself is never
        // touched here.
        let _root = FixtureRoot::new("report");
        crate::device_map::save_device_map_for_test(&obj(vec![
            ("device", s("fixture-mystery")),
            ("kind", s("mystery-hub")),
            ("address", s("10.0.0.9")),
            (
                "ports",
                Arr(vec![obj(vec![
                    ("port", Num("8443".into())),
                    ("transport", s("tcp")),
                    ("state", s("open")),
                    ("banner", s("MAGIC/1.0")),
                    ("tls", obj(vec![("present", Bool(true)), ("handshake_complete", Bool(true))])),
                ])]),
            ),
        ]))
        .expect("the mystery fixture map saves");

        let mut values = BTreeMap::new();
        values.insert("device".to_owned(), s("fixture-mystery"));
        let mut options = BTreeMap::new();
        options.insert("reason".to_owned(), s("nothing REA knows speaks MAGIC/1.0"));
        let report = super::super::invoke::command(command("report-unmapped-device"), &values, &options)
            .expect("report-unmapped-device answers with the report");
        assert_eq!(report.get("format").unwrap().text().unwrap(), "rea-unmapped-device-report");
        assert_eq!(report.get("device").unwrap().text().unwrap(), "fixture-mystery");
        assert_eq!(report.get("mapped_access_available").unwrap(), &Bool(false));
        assert_eq!(
            report.get("failure_reason").unwrap().text().unwrap(),
            "nothing REA knows speaks MAGIC/1.0",
            "the caller's reason is carried through"
        );
        let fingerprint = report.get("fingerprint").unwrap();
        assert_eq!(fingerprint.get("open_ports").unwrap().array().unwrap().len(), 1);
        assert!(
            fingerprint
                .get("not_recorded")
                .unwrap()
                .array()
                .unwrap()
                .iter()
                .filter_map(|item| item.text().ok())
                .any(|part| part == "protocols"),
            "the part nobody recorded is named rather than read as a negative"
        );
        let report_path = report.get("report_path").unwrap().text().unwrap().to_owned();
        assert!(
            std::path::Path::new(&report_path).exists(),
            "the report file is written where the answer says: {report_path}"
        );

        let mut row_options = BTreeMap::new();
        row_options.insert("device".to_owned(), s("fixture-mystery"));
        let row_answer = super::super::invoke::command(
            command("unmapped-report-to-row"),
            &BTreeMap::new(),
            &row_options,
        )
        .expect("unmapped-report-to-row answers with the suggested row");
        let row = row_answer.get("row").unwrap();
        assert_eq!(row.get("id").unwrap().text().unwrap(), "rea_iot_unmapped_mystery_hub");
        assert!(row
            .get("owner")
            .unwrap()
            .text()
            .unwrap()
            .contains("the outer loop adjudicates"),
            "the row names who decides, and REA is not the decider"
        );
        assert!(row
            .get("source")
            .unwrap()
            .text()
            .unwrap()
            .contains(&report_path));
        assert!(row.get("promised_capability").unwrap().text().unwrap().len() > 40);
        assert!(!row.get("acceptance_criteria").unwrap().array().unwrap().is_empty());
        assert!(!row.get("intended_files").unwrap().array().unwrap().is_empty());
        assert_eq!(row_answer.get("validated").unwrap(), &Bool(true));
        assert!(
            std::path::Path::new(row_answer.get("row_path").unwrap().text().unwrap()).exists(),
            "the suggested row is written beside the report"
        );
        assert!(
            row_answer
                .get("statement")
                .unwrap()
                .text()
                .unwrap()
                .contains("REA does not edit the ledger"),
            "the answer states the ledger boundary"
        );
    }
}
