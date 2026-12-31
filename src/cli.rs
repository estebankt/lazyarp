//! Command line arguments.

pub const HELP: &str = "\
Network scanner with a terminal UI

Usage: lazyarp [OPTIONS]

Options:
  -i, --interface <NAME>  Scan the network on this interface
      --list-interfaces   List the interfaces that can be scanned and exit
  -h, --help              Print help
  -V, --version           Print version
";

#[derive(Debug, Default, PartialEq)]
pub struct Options {
    pub interface: Option<String>,
}

#[derive(Debug, PartialEq)]
pub enum Command {
    Run(Options),
    ListInterfaces,
    Help,
    Version,
}

pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut options = Options::default();
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        let (name, mut value) = match arg.split_once('=') {
            Some((name, value)) if name.starts_with("--") => (name, Some(value.to_string())),
            _ => (arg.as_str(), None),
        };
        match name {
            "-i" | "--interface" => {
                let given = value.take().or_else(|| args.next());
                match given.filter(|v| !v.is_empty()) {
                    Some(given) => options.interface = Some(given),
                    None => return Err(format!("{name} needs an interface name")),
                }
            }
            "--list-interfaces" => return Ok(Command::ListInterfaces),
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version" => return Ok(Command::Version),
            _ => return Err(format!("unknown argument '{arg}'")),
        }
        if value.is_some() {
            return Err(format!("{name} doesn't take a value"));
        }
    }
    Ok(Command::Run(options))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_words(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(String::from))
    }

    fn on_interface(name: &str) -> Result<Command, String> {
        Ok(Command::Run(Options {
            interface: Some(name.to_string()),
        }))
    }

    #[test]
    fn no_arguments_runs_with_defaults() {
        assert_eq!(parse_words(""), Ok(Command::Run(Options::default())));
    }

    #[test]
    fn interface_in_every_spelling() {
        assert_eq!(parse_words("-i eth0"), on_interface("eth0"));
        assert_eq!(parse_words("--interface eth0"), on_interface("eth0"));
        assert_eq!(parse_words("--interface=eth0"), on_interface("eth0"));
        assert!(parse_words("--interface").is_err());
        assert!(parse_words("--interface=").is_err());
    }

    #[test]
    fn commands_that_print_and_exit() {
        assert_eq!(
            parse_words("--list-interfaces"),
            Ok(Command::ListInterfaces)
        );
        assert_eq!(parse_words("-V"), Ok(Command::Version));
        assert_eq!(parse_words("--help"), Ok(Command::Help));
    }

    #[test]
    fn rejects_what_it_does_not_know() {
        assert!(parse_words("--interfaces eth0").is_err());
        assert!(parse_words("eth0").is_err());
    }
}
