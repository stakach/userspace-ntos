//! `check` recovers the volume from the disk of every cut of a recorded boot. `tear` makes the
//! disk of one cut, to boot from it.

use std::error::Error;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::process::ExitCode;

use disk_power_cut::{check, tear, Recording, SECTOR};
use nt_boot_volume::RESERVE_SECTORS;

const USAGE: &str = "usage: disk-power-cut check <disk before> <write log> <system hive path> [random cuts]
       disk-power-cut tear <disk before> <write log> [seed]";

/// The reserved area lies behind everything that the partition table covers.
fn reserve_start(disk: &mut File) -> Result<u64, Box<dyn Error>> {
    let mut sector = [0u8; SECTOR];
    disk.seek(SeekFrom::Start(SECTOR as u64))?;
    disk.read_exact(&mut sector)?;
    let header = nt_fs::parse_gpt_header(&sector, 1).map_err(|error| format!("{error:?}"))?;
    header.disk_sectors().ok_or_else(|| "partition table size".into())
}

fn run(arguments: &[String]) -> Result<ExitCode, Box<dyn Error>> {
    let [command, disk, log, rest @ ..] = arguments else {
        return Err(USAGE.into());
    };
    let recording = Recording::read(BufReader::new(File::open(log)?))
        .map_err(|error| format!("{log}: {error:?}"))?;
    let writes: usize = recording.epochs.iter().map(|epoch| epoch.writes.len()).sum();
    println!("recorded: {writes} writes, {} flushes", recording.epochs.len() - 1);
    match (command.as_str(), rest) {
        ("check", [system_hive, random @ ..]) => {
            let random = random.first().map_or(Ok(2), |random| random.parse())?;
            let mut disk = File::open(disk)?;
            let start = reserve_start(&mut disk)?;
            let mut reserve = vec![0; RESERVE_SECTORS as usize * SECTOR];
            disk.seek(SeekFrom::Start(start * SECTOR as u64))?;
            disk.read_exact(&mut reserve)?;
            let report = check(reserve, start, &recording, system_hive, random);
            println!(
                "cuts: {} recovered to the flush before {}, to the flush after {}, wrong {}",
                report.cuts, report.old, report.new, report.failures.len(),
            );
            println!("sectors written outside the reserved area: {}", report.elsewhere);
            for (flush, kept, failure) in &report.failures {
                println!("FAIL after flush {flush}, kept {kept}: {failure:?}");
            }
            let passed = report.failures.is_empty() && report.cuts != 0;
            println!("{}", if passed { "PASS" } else { "FAIL" });
            Ok(if passed { ExitCode::SUCCESS } else { ExitCode::FAILURE })
        }
        ("tear", seed) => {
            let seed = seed.first().map_or(Ok(1), |seed| seed.parse())?;
            let mut disk = OpenOptions::new().read(true).write(true).open(disk)?;
            let start = reserve_start(&mut disk)?;
            let torn = tear(&mut disk, start..start + RESERVE_SECTORS, &recording, seed)?
                .ok_or("no write to cut in two")?;
            disk.sync_all()?;
            println!(
                "cut after flush {}: {} later sectors kept, {} lost",
                torn.flush, torn.kept, torn.lost,
            );
            Ok(ExitCode::SUCCESS)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    run(&arguments).unwrap_or_else(|error| {
        eprintln!("{error}");
        ExitCode::from(2)
    })
}
