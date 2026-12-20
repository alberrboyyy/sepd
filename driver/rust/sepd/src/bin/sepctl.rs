//! sepctl — client of `sepd serve` (`docs/sepd_serve.md`). Meant for `pam_exec.so quiet stdout`:
//!   sepctl verify [--timeout-ms N]
//! At `{"ev":"armed"}` ONE line « Touch ID : posez le doigt » on stdout (flushed); nothing else on stdout nor stderr
//! (with pam_exec `stdout`, stderr is merged and shown). Never reads stdin; socket path fixed (/run/sepd/sock); no
//! environment used. Exit code: 0 match, 1 no_match, 2 retry, 3 timeout, 4 unavailable, 5 locked, 6 sepd unreachable
//! or protocol error, 64 usage.
use sepd::serve::{client_verify, exit_code, EXIT_NO_SEPD, EXIT_USAGE, SOCK, TIMEOUT_DEFAULT_MS};
use std::io::Write;
use std::path::Path;
use std::process::exit;

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let t = match a.iter().map(String::as_str).collect::<Vec<_>>()[..] {
        ["verify"] => TIMEOUT_DEFAULT_MS,
        ["verify", "--timeout-ms", n] => n.parse().unwrap_or_else(|_| exit(EXIT_USAGE)),
        _ => exit(EXIT_USAGE),
    };
    let r = client_verify(Path::new(SOCK), t, &mut || {
        let mut o = std::io::stdout().lock();
        let _ = writeln!(o, "Touch ID : posez le doigt").and_then(|()| o.flush());
    });
    exit(match r {
        Ok(o) => exit_code(o),
        Err(_) => EXIT_NO_SEPD,
    })
}
