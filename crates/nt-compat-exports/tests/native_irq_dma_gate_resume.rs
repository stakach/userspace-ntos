//! Exercise the native broker's entered DMA gate service across real gate releases.

use std::process::Command;

#[test]
fn dma_gate_resume_reauthenticates_and_completes_exact_services() {
    let source = include_str!("../../../components/ntos-executive/src/hosted_irq_broker.rs");
    let resume_start = source.find("    unsafe fn resume_parked_service(").unwrap();
    let resume_end = resume_start + source[resume_start..].find("    fn lane(").unwrap();
    let service_start = source.find("    unsafe fn service_and_resume(").unwrap();
    let service_end = service_start
        + source[service_start..].find("    unsafe fn release_service_locks(").unwrap();
    let gate = include_str!("../../nt-dma-manager/src/allocation_gate.rs");
    let gate = gate.split("\n#[cfg(test)]").next().unwrap();
    let support = include_str!("native_irq_dma_gate_resume_fixture.rs.txt");
    let cases = include_str!("native_irq_dma_gate_resume_cases.rs.txt");
    let fixture = format!(
        "mod allocation_gate {{\n{gate}\n}}\n{support}\n{}\n{}\n}}\n{cases}",
        &source[resume_start..resume_end], &source[service_start..service_end],
    );
    let directory = std::env::temp_dir().join(format!(
        "nt-irq-dma-gate-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos(),
    ));
    std::fs::create_dir(&directory).unwrap();
    let input = directory.join("fixture.rs");
    let binary = directory.join("fixture-tests");
    std::fs::write(&input, fixture).unwrap();
    let compiled = Command::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()))
        .args(["--edition=2021", "--test", "-Awarnings"])
        .arg(&input).arg("-o").arg(&binary).output().unwrap();
    assert!(compiled.status.success(), "native DMA gate fixture must compile:\n{}",
        String::from_utf8_lossy(&compiled.stderr));
    let result = Command::new(&binary).arg("--test-threads=1").output().unwrap();
    let _ = std::fs::remove_dir_all(&directory);
    assert!(result.status.success(), "native DMA gate contract failed:\n{}{}",
        String::from_utf8_lossy(&result.stdout), String::from_utf8_lossy(&result.stderr));
}
