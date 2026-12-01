fn main() {
    if let Some(code) = ssh_transport::jump_proxy::maybe_run_from_env() {
        std::process::exit(code);
    }
    if let Err(error) = ssh_transport::askpass::run_helper_from_env() {
        eprintln!("nebulaterm-askpass failed: {error:#}");
        std::process::exit(1);
    }
}
