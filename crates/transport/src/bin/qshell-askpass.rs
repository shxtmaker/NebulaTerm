fn main() {
    if let Err(error) = ssh_transport::askpass::run_helper_from_env() {
        eprintln!("qshell-askpass failed: {error:#}");
        std::process::exit(1);
    }
}
