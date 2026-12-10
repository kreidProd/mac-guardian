use macguardian_lib::incident::execute_panic_lockdown;
use macguardian_lib::intel::{create_immutable_snapshot, run_osv_scan};
use macguardian_lib::pqc::{audit_host_pqc, ensure_mldsa87_keypair, set_ssh_pqc_kex};
use macguardian_lib::scanner::{execute_host_scan, inspect_file_path, resolve_repo_root};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let root = resolve_repo_root();
    let cmd = args.first().map(String::as_str).unwrap_or("scan");

    match cmd {
        "inspect" => {
            if let Some(target) = args.get(1) {
                let info = inspect_file_path(target);
                println!("{}", serde_json::to_string_pretty(&info).unwrap_or_default());
            }
        }
        "--pqc-audit" => {
            let pqc = audit_host_pqc(&root);
            println!("{}", serde_json::to_string_pretty(&pqc).unwrap_or_default());
        }
        "--arm-pqc" => {
            let _ = ensure_mldsa87_keypair(&root);
            let _ = set_ssh_pqc_kex(true);
            let st = create_immutable_snapshot(&root).unwrap_or_else(|e| exit_err(&e));
            println!(
                "Armed PQC (ML-DSA-87 + SSH mlkem768x25519-sha256). Signed snapshots: {}/{}",
                st.signed_snapshots, st.immutable_snapshots
            );
        }
        "--panic-drill" | "--panic-contain" => {
            let contain = cmd == "--panic-contain";
            match execute_panic_lockdown(&root, contain) {
                Ok(rep) => println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default()),
                Err(e) => exit_err(&e),
            }
        }
        "--osv" => match run_osv_scan(&root, args.get(1).map(String::as_str), false) {
            Ok(osv) => println!("{}", serde_json::to_string_pretty(&osv).unwrap_or_default()),
            Err(e) => exit_err(&e),
        },
        "--snapshot" => match create_immutable_snapshot(&root) {
            Ok(st) => println!(
                "Immutable snapshot sealed & ML-DSA-87 signed ({}/{}).",
                st.signed_snapshots, st.immutable_snapshots
            ),
            Err(e) => exit_err(&e),
        },
        _ => {
            let rebaseline = args.iter().any(|a| a == "--rebaseline");
            match execute_host_scan(&root, rebaseline) {
                Ok(d) => println!(
                    "Mac Guardian Rust Audit ({}) -> status={} found={} check={}",
                    d.date, d.status, d.found_count, d.check_count
                ),
                Err(e) => exit_err(&e),
            }
        }
    }
}

fn exit_err(msg: &str) -> ! {
    eprintln!("Mac Guardian error: {msg}");
    std::process::exit(1);
}
