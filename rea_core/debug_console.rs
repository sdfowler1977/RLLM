//! The file and network statements shared by REA's debug consoles.
//!
//! Both shipped debug consoles - the GDB-compatible session engine and the
//! native debug session engine - answer the same statements through this
//! module, so one statement means one thing in either console and the
//! published command set can be described once.
//!
//! Every statement runs inside this process. A file statement uses the
//! platform's own filesystem calls; a network statement uses the product's
//! own TCP and TLS client. No program is launched, no shell is started and
//! no statement reads or writes past the bounds this module states.

#[path = "debug_console/files.rs"]
pub(crate) mod files;
#[path = "debug_console/network.rs"]
pub(crate) mod network;

/// The file and network statements: the name, the argument it takes and
/// what it reports.
pub(crate) const STATEMENTS: &[(&str, &str, &str)] = &[
    ("pwd", "", "print the console's working directory"),
    ("cd", "<path>", "move the console's working directory"),
    ("ls", "[path]", "list the entries of a directory"),
    ("cat", "<path>", "read a file"),
    ("stat", "<path>", "describe a path"),
    ("http", "<url>", "fetch a URL over HTTP or HTTPS"),
    ("tcp", "<host> <port>", "open a TCP connection and report it"),
    ("dns", "<host>", "resolve a host name"),
];

/// The statements as a help block, one statement per line.
///
/// The block names every statement, the argument it takes and the bound it
/// applies, so a reader of the console help can see where a statement ends.
pub(crate) fn statement_help() -> String {
    let shapes: Vec<String> = STATEMENTS
        .iter()
        .map(|(name, argument, _)| {
            if argument.is_empty() {
                (*name).to_owned()
            } else {
                format!("{name} {argument}")
            }
        })
        .collect();
    let width = shapes.iter().map(|shape| shape.len()).max().unwrap_or(0);
    let mut text = String::new();
    for ((_, _, description), shape) in STATEMENTS.iter().zip(shapes.iter()) {
        text.push_str(&format!("  {shape:<width$}  {description}\n", width = width));
    }
    text
}

/// Whether a verb names one of the statements.
pub(crate) fn is_statement(verb: &str) -> bool {
    let verb = verb.to_ascii_lowercase();
    STATEMENTS.iter().any(|(name, _, _)| *name == verb)
}

/// Run one file or network statement.
///
/// The verb is the statement's name and the argument is the text that
/// follows it. The console's working directory is the base of every
/// relative path, and the `cd` statement moves it.
pub(crate) fn run(
    verb: &str,
    argument: &str,
    working_directory: &mut Option<std::path::PathBuf>,
) -> Result<String, String> {
    match verb.to_ascii_lowercase().as_str() {
        "pwd" => files::working_directory(working_directory),
        "cd" => files::change_working_directory(argument, working_directory),
        "ls" => files::list(argument, working_directory),
        "cat" => files::read(argument, working_directory),
        "stat" => files::describe(argument, working_directory),
        "http" => network::fetch(argument),
        "tcp" => network::probe(argument),
        "dns" => network::resolve_host(argument),
        other => Err(format!(
            "the console file and network command set does not implement {other}"
        )),
    }
}

/// End one answer with exactly one line ending.
///
/// The debug consoles write their answers as lines, and a file's own text
/// may already end with one.
pub(crate) fn terminate(text: String) -> String {
    if text.ends_with('\n') {
        text
    } else {
        format!("{text}\n")
    }
}

/// The text of one byte run, with the count of invalid byte sequences.
///
/// A run that is not text is shown as it was read, with the sequences that
/// could not be decoded counted and reported.
pub(crate) fn decode(bytes: &[u8]) -> (String, usize) {
    match std::str::from_utf8(bytes) {
        Ok(text) => (text.to_owned(), 0),
        Err(_) => {
            let mut invalid = 0usize;
            let mut index = 0usize;
            while index < bytes.len() {
                match std::str::from_utf8(&bytes[index..]) {
                    Ok(_) => break,
                    Err(error) => {
                        invalid += 1;
                        let valid = error.valid_up_to();
                        let bad = error
                            .error_len()
                            .unwrap_or(bytes.len() - index - valid)
                            .max(1);
                        index += valid + bad;
                    }
                }
            }
            (String::from_utf8_lossy(bytes).into_owned(), invalid)
        }
    }
}
