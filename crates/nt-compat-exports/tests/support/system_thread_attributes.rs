//! Compile the PM's actual anonymous flag policy into isolated native adapter fixtures.
pub fn policy() -> String {
    let source = include_str!("../../../nt-process/src/native_handle.rs");
    let mut code = String::from("const STATUS_INVALID_PARAMETER:u32=0xc000000d;\n");
    for name in ["OBJ_KERNEL_HANDLE", "OBJ_INHERIT", "OBJ_CASE_INSENSITIVE"] {
        let prefix = format!("pub const {name}:");
        code.push_str(source.lines().find(|line| line.starts_with(&prefix)).expect(name));
        code.push('\n');
    }
    let start = source.find("pub fn system_thread_handle_attributes(").unwrap();
    let end = start + source[start..].find("\n}").unwrap() + 2;
    code.push_str(&source[start..end]);
    code
}
