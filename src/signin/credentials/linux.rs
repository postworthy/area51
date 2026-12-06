use std::{
    collections::HashMap,
    fs,
    io::Write,
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use secret_service::{
    EncryptionType,
    blocking::{Collection, Item, SecretService},
};
use zeroize::Zeroizing;

use super::SERVICE;
use crate::Result;

const SERVICE_NAME: &str = "org.freedesktop.secrets";
const SERVICE_PATH: &str = "/org/freedesktop/secrets";
const SERVICE_INTERFACE: &str = "org.freedesktop.Secret.Service";
const CONTENT_TYPE: &str = "application/json";
const DBUS: &str = "org.freedesktop.DBus";
const DBUS_PATH: &str = "/org/freedesktop/DBus";
const FIXTURE_TIMEOUT: Duration = Duration::from_secs(5);

pub(super) struct Backend(PathBuf);

impl Backend {
    pub(in crate::signin) fn director() -> Result<Self> {
        // SAFETY: geteuid has no arguments or side effects.
        let uid = unsafe { libc::geteuid() };
        let socket = PathBuf::from(format!("/run/user/{uid}/bus"));
        let metadata =
            fs::symlink_metadata(&socket).map_err(|_| "Director user bus is unavailable")?;
        if !metadata.file_type().is_socket() || metadata.uid() != uid {
            return Err("Director user bus is not an owned Unix socket".into());
        }
        let backend = Self(socket);
        unlocked_default(&backend.service()?)?;
        Ok(backend)
    }
    fn service(&self) -> Result<SecretService<'static>> {
        let connection = connect(&self.0)?;
        SecretService::connect_with_existing(EncryptionType::Dh, connection)
            .map_err(|_| "encrypted Secret Service session unavailable".into())
    }

    pub(super) fn create(&self, locator: &str, bytes: &[u8]) -> Result<()> {
        let service = self.service()?;
        let collection = unlocked_default(&service)?;
        if find(&collection, locator)?.is_some() {
            return Err("this account registration already exists in the Director store".into());
        }
        collection
            .create_item(
                "AREA51 Director credential",
                attributes(locator),
                bytes,
                false,
                CONTENT_TYPE,
            )
            .map_err(|_| "could not create native credential item")?;
        find(&collection, locator)?.ok_or("new credential item was not found after creation")?;
        Ok(())
    }

    pub(super) fn put(&self, locator: &str, bytes: &[u8]) -> Result<()> {
        let service = self.service()?;
        let collection = unlocked_default(&service)?;
        if let Some(item) = find(&collection, locator)? {
            item.set_secret(bytes, CONTENT_TYPE)
                .map_err(|_| "could not replace native credential item")?;
        } else {
            collection
                .create_item(
                    "AREA51 Director credential",
                    attributes(locator),
                    bytes,
                    true,
                    CONTENT_TYPE,
                )
                .map_err(|_| "could not create native credential item")?;
        }
        Ok(())
    }

    pub(super) fn get(&self, locator: &str) -> Result<Option<Zeroizing<Vec<u8>>>> {
        let service = self.service()?;
        let collection = unlocked_default(&service)?;
        find(&collection, locator)?
            .map(|item| {
                item.get_secret()
                    .map(Zeroizing::new)
                    .map_err(|_| "could not load native credential item".into())
            })
            .transpose()
    }

    pub(super) fn remove(&self, locator: &str) -> Result<()> {
        let service = self.service()?;
        let collection = unlocked_default(&service)?;
        if let Some(item) = find(&collection, locator)? {
            item.delete()
                .map_err(|_| "could not remove native credential item")?;
        }
        Ok(())
    }
}

fn connect(path: &Path) -> Result<zbus::Connection> {
    connect_with_timeout(path, None)
}

fn connect_with_timeout(path: &Path, timeout: Option<Duration>) -> Result<zbus::Connection> {
    let stream =
        UnixStream::connect(path).map_err(|_| "Director Secret Service bus unavailable")?;
    let mut builder = zbus::connection::Builder::unix_stream(stream);
    if let Some(timeout) = timeout {
        builder = builder.method_timeout(timeout);
    }
    zruntime::block_on(builder.build())
        .map_err(|_| "could not connect to the Director Secret Service bus".into())
}

fn unlocked_default<'a>(service: &'a SecretService<'a>) -> Result<Collection<'a>> {
    let collection = service
        .get_default_collection()
        .map_err(|_| "Director default credential collection unavailable")?;
    if collection
        .is_locked()
        .map_err(|_| "could not determine credential collection lock status")?
    {
        return Err("Director credential collection is locked".into());
    }
    Ok(collection)
}

fn attributes(locator: &str) -> HashMap<&str, &str> {
    HashMap::from([("application", SERVICE), ("account", locator)])
}

fn find<'a>(collection: &'a Collection<'a>, locator: &str) -> Result<Option<Item<'a>>> {
    let mut matches = collection
        .search_items(attributes(locator))
        .map_err(|_| "could not find native credential item")?;
    if matches.len() > 1 {
        return Err("ambiguous native credential items".into());
    }
    let item = matches.pop();
    if let Some(item) = &item
        && item
            .is_locked()
            .map_err(|_| "could not determine credential item lock status")?
    {
        return Err("Director credential item is locked".into());
    }
    Ok(item)
}

struct FixtureProcess(Child);

impl Drop for FixtureProcess {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub(super) fn fixture(run: impl FnOnce(&dyn Fn() -> Result<Backend>) -> Result<()>) -> Result<()> {
    fixture_with_endpoint(|open, _| run(open))
}

pub(super) fn fixture_with_endpoint(
    run: impl FnOnce(&dyn Fn() -> Result<Backend>, &std::path::Path) -> Result<()>,
) -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("a51-keyring.")
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")?;
    let base = temp.path();
    for name in ["data", "config", "cache", "state", "control"] {
        fs::create_dir(base.join(name))?;
    }
    let socket = base.join("bus");
    let address = format!("unix:path={}", socket.display());
    let _bus = FixtureProcess(
        Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--address", &address])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "could not launch private credential fixture bus")?,
    );
    wait_for(
        || Ok(socket.exists().then_some(())),
        "private credential fixture bus did not start",
    )?;
    let connection = connect_with_timeout(&socket, Some(FIXTURE_TIMEOUT))?;
    let keyring = || {
        let mut command = Command::new("gnome-keyring-daemon");
        command
            .arg("--control-directory")
            .arg(base.join("control"))
            .env("DBUS_SESSION_BUS_ADDRESS", &address)
            .env_remove("GNOME_KEYRING_CONTROL")
            .env("XDG_RUNTIME_DIR", base)
            .env("XDG_DATA_HOME", base.join("data"))
            .env("XDG_CONFIG_HOME", base.join("config"))
            .env("XDG_CACHE_HOME", base.join("cache"))
            .env("XDG_STATE_HOME", base.join("state"))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        command
    };
    let password = Zeroizing::new(super::super::secret()?);
    // Run the unlock in the foreground process we own. A separate --unlock
    // invocation can daemonize and compete for the private service name.
    let (_daemon, owner) = start_daemon(&keyring, &connection, &password)?;
    let login = wait_for(
        || {
            let path = fixture_read_alias(&connection, owner.as_str(), "login")?;
            if path.as_str() == "/" {
                return Ok(None);
            }
            Ok(fixture_login_unlocked(&connection, owner.as_str(), &path)?.map(|()| path))
        },
        "private fixture login collection did not become available and unlocked",
    )?;
    zruntime::block_on(connection.call_method(
        Some(owner.as_str()),
        SERVICE_PATH,
        Some(SERVICE_INTERFACE),
        "SetAlias",
        &("default", &login),
    ))
    .map_err(|error| fixture_bus_error("private fixture SetAlias failed", &error))?;
    if fixture_read_alias(&connection, owner.as_str(), "default")? != login {
        return Err("private fixture default alias does not identify the login collection".into());
    }
    if !base.join("data/keyrings/login.keyring").is_file() {
        return Err("private fixture did not create the expected native keyring file".into());
    }
    run(&|| Ok(Backend(socket.clone())), &socket)
}

fn fixture_bus_error(context: &str, error: &zbus::Error) -> String {
    // D-Bus error names are structured. Do not print message bodies or details.
    match error {
        zbus::Error::MethodError(name, _, _) => format!("{context}: {name}"),
        zbus::Error::FDO(error) => format!("{context}: {}", zbus::DBusError::name(error.as_ref())),
        zbus::Error::InputOutput(error) => format!("{context}: D-Bus I/O {:?}", error.kind()),
        _ => format!("{context}: D-Bus reply could not be validated"),
    }
}

fn fixture_service_owner(
    connection: &zbus::Connection,
) -> Result<Option<zbus::names::OwnedUniqueName>> {
    match zruntime::block_on(connection.call_method(
        Some(DBUS),
        DBUS_PATH,
        Some(DBUS),
        "GetNameOwner",
        &(SERVICE_NAME,),
    )) {
        Ok(reply) => Ok(Some(
            reply
                .body()
                .deserialize()
                .map_err(|_| "private service owner reply is invalid")?,
        )),
        Err(zbus::Error::FDO(error)) if matches!(*error, zbus::fdo::Error::NameHasNoOwner(_)) => {
            Ok(None)
        }
        Err(error) => {
            Err(fixture_bus_error("private fixture owner discovery failed", &error).into())
        }
    }
}

fn fixture_owner_for_pid(
    connection: &zbus::Connection,
    expected_pid: u32,
) -> Result<Option<zbus::names::OwnedUniqueName>> {
    let Some(owner) = fixture_service_owner(connection)? else {
        return Ok(None);
    };
    match zruntime::block_on(connection.call_method(
        Some(DBUS),
        DBUS_PATH,
        Some(DBUS),
        "GetConnectionUnixProcessID",
        &(owner.as_str(),),
    )) {
        Ok(reply) => {
            let pid: u32 = reply
                .body()
                .deserialize()
                .map_err(|_| "private service owner PID reply is invalid")?;
            if pid != expected_pid {
                return Err(
                    "private Secret Service bus name is owned by an unexpected process".into(),
                );
            }
            Ok(Some(owner))
        }
        // A name can disappear between the two bus lookups during a restart.
        Err(zbus::Error::FDO(error)) if matches!(*error, zbus::fdo::Error::NameHasNoOwner(_)) => {
            Ok(None)
        }
        Err(error) => {
            Err(fixture_bus_error("private fixture owner PID discovery failed", &error).into())
        }
    }
}

fn start_daemon(
    keyring: &impl Fn() -> Command,
    connection: &zbus::Connection,
    password: &str,
) -> Result<(FixtureProcess, zbus::names::OwnedUniqueName)> {
    if fixture_service_owner(connection)?.is_some() {
        return Err("private Secret Service bus name already owned before startup".into());
    }
    let mut daemon = FixtureProcess(
        keyring()
            .args(["--foreground", "--components=secrets", "--unlock"])
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|_| "could not start private Secret Service daemon")?,
    );
    daemon
        .0
        .stdin
        .take()
        .ok_or("synthetic collection password pipe unavailable")?
        .write_all(password.as_bytes())?;
    let expected_pid = daemon.0.id();
    let owner = wait_for(
        || {
            if let Some(status) = daemon.0.try_wait()? {
                return Err(format!(
                    "private Secret Service daemon exited before registration: {status}"
                )
                .into());
            }
            fixture_owner_for_pid(connection, expected_pid)
        },
        "private Secret Service daemon did not register its own bus name",
    )?;
    Ok((daemon, owner))
}

fn fixture_read_alias(
    connection: &zbus::Connection,
    owner: &str,
    alias: &str,
) -> Result<zbus::OwnedObjectPath> {
    let reply = zruntime::block_on(connection.call_method(
        Some(owner),
        SERVICE_PATH,
        Some(SERVICE_INTERFACE),
        "ReadAlias",
        &(alias,),
    ))
    .map_err(|error| fixture_bus_error("private fixture ReadAlias failed", &error))?;
    reply
        .body()
        .deserialize()
        .map_err(|_| "private fixture alias reply did not contain an object path".into())
}

fn fixture_login_unlocked(
    connection: &zbus::Connection,
    owner: &str,
    path: &zbus::OwnedObjectPath,
) -> Result<Option<()>> {
    match zruntime::block_on(connection.call_method(
        Some(owner),
        path.as_str(),
        Some("org.freedesktop.DBus.Properties"),
        "Get",
        &("org.freedesktop.Secret.Collection", "Locked"),
    )) {
        Ok(reply) => {
            let value = reply
                .body()
                .deserialize::<zbus::OwnedVariant>()
                .map_err(|_| "private fixture login lock reply is invalid")?;
            let locked = bool::try_from(value)
                .map_err(|_| "private fixture login lock status is invalid")?;
            Ok((!locked).then_some(()))
        }
        Err(zbus::Error::FDO(error))
            if matches!(
                *error,
                zbus::fdo::Error::UnknownObject(_) | zbus::fdo::Error::UnknownMethod(_)
            ) =>
        {
            Ok(None)
        }
        Err(error) => {
            Err(fixture_bus_error("private fixture login readiness failed", &error).into())
        }
    }
}

fn wait_for<T>(mut ready: impl FnMut() -> Result<Option<T>>, error: &'static str) -> Result<T> {
    let deadline = Instant::now() + FIXTURE_TIMEOUT;
    loop {
        if let Some(value) = ready()? {
            return Ok(value);
        }
        if Instant::now() >= deadline {
            return Err(error.into());
        }
        thread::sleep(Duration::from_millis(20));
    }
}
