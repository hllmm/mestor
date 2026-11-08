use mestor_authentication::opaque::QualificationSetup;
use std::{
    fs::{File, OpenOptions},
    io::{self, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::ExitCode,
};

pub fn parse(mut args: Vec<String>) -> Result<(Vec<String>, Option<QualificationSetup>), ExitCode> {
    let mut setup = None;
    match args.as_slice() {
        [command, path] if command == "qa-init-accounts" => {
            return Err(match initialize(Path::new(path)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => failed(),
            });
        }
        [command, path, ..] if command == "qa-serve-accounts" => {
            setup = Some(load(Path::new(path)).map_err(|_| failed())?);
            args.drain(..2);
        }
        _ => {}
    }
    Ok((args, setup))
}

fn failed() -> ExitCode {
    eprintln!("Private qualification setup failed");
    ExitCode::FAILURE
}

fn initialize(path: &Path) -> io::Result<()> {
    let (pin, record) =
        QualificationSetup::generate_record().map_err(|_| io::ErrorKind::InvalidData)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(&record)?;
    file.sync_all()?;
    let mut output = io::stdout().lock();
    for byte in pin {
        write!(output, "{byte:02x}")?;
    }
    writeln!(output)
}

fn load(path: &Path) -> io::Result<QualificationSetup> {
    let file = File::open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.permissions().mode() & 0o077 != 0 || meta.len() > 256 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    QualificationSetup::read_record(file).map_err(|_| io::ErrorKind::InvalidData.into())
}
