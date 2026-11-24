fn main() {
    if let Err(error) = ssh_transport::askpass::run_helper_from_env() {
        eprintln!("nebulaterm-askpass failed: {error:#}");
        std::process::exit(1);
    }
}
