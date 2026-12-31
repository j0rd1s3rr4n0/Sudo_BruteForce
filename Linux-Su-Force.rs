// Laboratory authentication-policy simulator.
// Consumes synthetic ACCEPT / DENY events, never passwords or Linux accounts.
use std::{env, fs, process::ExitCode};

const MAX_FAILURES: u32 = 3;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    if args.len() != 3 {
        eprintln!("Usage: {} LAB_ID SCENARIO_FILE", args[0]);
        return ExitCode::from(2);
    }

    let scenario = match fs::read_to_string(&args[2]) {
        Ok(value) => value,
        Err(err) => {
            eprintln!("Error reading scenario: {err}");
            return ExitCode::from(2);
        }
    };

    println!("\x1b[1;34m=== Linux SU Audit Simulator ===\x1b[0m");
    println!("Lab identity: {}", args[1]);
    let mut failures = 0u32;

    for (index, line) in scenario.lines().enumerate() {
        match line.trim() {
            "" => continue,
            "ACCEPT" => {
                println!("Event {}: simulated acceptance", index + 1);
                return ExitCode::SUCCESS;
            }
            "DENY" => {
                failures += 1;
                println!("Event {}: simulated rejection ({failures}/{MAX_FAILURES})", index + 1);
                if failures >= MAX_FAILURES {
                    println!("Simulated account locked");
                    return ExitCode::from(3);
                }
            }
            _ => {
                eprintln!("Invalid event on line {}: expected ACCEPT or DENY", index + 1);
                return ExitCode::from(2);
            }
        }
    }
    println!("Scenario finished without acceptance");
    ExitCode::from(1)
}
