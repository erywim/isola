#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

fn main() {
    if let Some(port_override) = claude_proxy_hub_lib::split_relay::parse_standalone_cli_args() {
        claude_proxy_hub_lib::split_relay::run_standalone_daemon(port_override);
        return;
    }
    claude_proxy_hub_lib::run()
}
