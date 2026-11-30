//! Command-line interface (clap), turned into the flat `Args` the commands
//! and the service use.

use clap::builder::styling::{AnsiColor, Effects, Style, Styles};
use clap::{CommandFactory, Parser, Subcommand};

use crate::Args;

const HEADER: Style = AnsiColor::Green.on_default().effects(Effects::BOLD);
const LITERAL: Style = AnsiColor::Cyan.on_default().effects(Effects::BOLD);
const PLACEHOLDER: Style = AnsiColor::Cyan.on_default();

const STYLES: Styles = Styles::styled()
    .header(HEADER)
    .usage(HEADER)
    .literal(LITERAL)
    .placeholder(PLACEHOLDER)
    .valid(LITERAL)
    .invalid(AnsiColor::Yellow.on_default().effects(Effects::BOLD))
    .error(AnsiColor::Red.on_default().effects(Effects::BOLD));

/// Help text with "# Heading" lines styled like clap's own headings. clap
/// strips the escape codes again when the output is not a color terminal.
fn styled(text: &str) -> String {
    let mut out = String::new();
    for line in text.lines() {
        match line.strip_prefix("# ") {
            Some(h) => out.push_str(&format!("{HEADER}{h}{HEADER:#}\n")),
            None => {
                out.push_str(line);
                out.push('\n');
            }
        }
    }
    out.trim_end().to_string()
}

const EXAMPLES: &str = "\
# Examples:
  ext4win list                          # find ext partitions on the disks
  ext4win mount disk1p2 L:              # mount disk 1, partition 2 at L:
  ext4win mount label:home H:           # the same by label (or uuid:1a2b...)
  ext4win mount D:\\images\\root.img      # an image file, at a free letter
  ext4win mounts                        # what the service has mounted
  ext4win umount L:                     # unmount it
  ext4win ls disk1p2 /etc               # browse without mounting
  ext4win completions powershell        # tab completion (see its --help)

# The service:
  With the ext4win service installed, `mount` returns at once and the mount
  stays until `umount`; read-only mounts of physical disks need no elevation.
  sudo ext4win service install          # once, from any terminal

  Without it, `mount` runs in the terminal until Ctrl+C, and physical disks
  need an elevated terminal (e.g. `sudo ext4win mount disk1p2`).";

const MOUNT_NOTES: &str = "\
# How it runs:
  If the ext4win service is running, it does the mount and this command
  returns at once; unmount with `ext4win umount`. Otherwise (or with
  --foreground) the mount lives in this terminal until Ctrl+C.

  Read-write mounts of physical disks need --allow-disk-rw and, through the
  service, an elevated terminal. A read-write mount cannot share its
  filesystem with another mount.

# Examples:
  ext4win mount disk1p2 L:              # read-only at L:
  ext4win mount disk1p2 C:\\mnt\\linux    # in a new folder
  ext4win mount --all                   # every ext partition found
  ext4win mount test.img T: --rw        # read-write (experimental)";

#[derive(Parser)]
#[command(
    name = "ext4win",
    version,
    about = "Linux ext2/ext3/ext4 filesystems on Windows, via WinFsp (read-only unless --rw)",
    styles = STYLES,
    after_help = styled(EXAMPLES),
    propagate_version = true,
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(clap::Args)]
struct Source {
    /// diskNpM (see `list`), label:NAME, uuid:UUID, \\.\PhysicalDriveN, or an image file
    source: String,
    /// Partition number on a disk or in an image
    #[arg(short, long, value_name = "N")]
    partition: Option<u32>,
    /// Do not replay a dirty journal; show the on-disk state as is
    #[arg(long)]
    no_journal: bool,
}

#[derive(Subcommand)]
enum Cmd {
    /// Mount a filesystem as a drive letter or folder
    #[command(after_help = styled(MOUNT_NOTES))]
    Mount {
        /// diskNpM (see `list`), label:NAME, uuid:UUID, \\.\PhysicalDriveN, or an image file
        #[arg(required_unless_present = "all")]
        source: Option<String>,
        /// Drive letter (X:) or a folder that does not exist yet [default: a free letter]
        mountpoint: Option<String>,
        /// Mount every ext partition found on the physical disks
        #[arg(long, conflicts_with_all = ["source", "mountpoint", "partition"])]
        all: bool,
        /// Partition number on a disk or in an image
        #[arg(short, long, value_name = "N")]
        partition: Option<u32>,
        /// Do not replay a dirty journal; show the on-disk state as is
        #[arg(long)]
        no_journal: bool,
        /// Mount in this terminal until Ctrl+C, even when the service runs
        #[arg(short, long)]
        foreground: bool,
        /// Unmount cleanly as soon as FILE exists (for scripts; implies --foreground)
        #[arg(long, value_name = "FILE")]
        stop_file: Option<String>,
        /// Show symlinks as the files/folders they point to, not as Windows symlinks
        #[arg(long)]
        follow_symlinks: bool,
        /// Log every failed lookup
        #[arg(short, long)]
        verbose: bool,
        /// Mount read-write: journaled and crash-safe, changes durable within ~1 s
        #[arg(long, help_heading = "Read-write (experimental)")]
        rw: bool,
        /// Make every operation durable before it returns
        #[arg(long, requires = "rw", help_heading = "Read-write (experimental)")]
        sync: bool,
        /// Allow --rw on a physical disk (back it up first)
        #[arg(long, requires = "rw", help_heading = "Read-write (experimental)")]
        allow_disk_rw: bool,
        /// Also write filesystems without a journal (not crash-safe)
        #[arg(long, requires = "rw", help_heading = "Read-write (experimental)")]
        allow_no_journal: bool,
    },
    /// Unmount a mount held by the service
    #[command(visible_alias = "unmount")]
    Umount {
        /// Drive letter, folder, or `all`
        target: String,
    },
    /// Show the mounts held by the service
    Mounts,
    /// Find ext partitions on the physical disks
    List,
    /// Show superblock details
    Info {
        #[command(flatten)]
        src: Source,
    },
    /// List a directory without mounting
    Ls {
        #[command(flatten)]
        src: Source,
        /// Directory inside the filesystem
        #[arg(default_value = "/")]
        path: String,
    },
    /// Write a file to stdout without mounting
    Cat {
        #[command(flatten)]
        src: Source,
        /// File inside the filesystem
        path: String,
    },
    /// Check checksums and consistency (read-only)
    Verify {
        #[command(flatten)]
        src: Source,
    },
    /// Manage the ext4win service (install/uninstall/start/stop need elevation)
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Print a tab-completion script for your shell
    #[command(after_help = styled(COMPLETION_NOTES))]
    Completions {
        /// powershell, bash, zsh, fish or elvish
        shell: clap_complete::Shell,
    },
}

const COMPLETION_NOTES: &str = "\
# Setup (PowerShell):
  Add this line to your profile (`notepad $PROFILE`), then open a new terminal:
  ext4win completions powershell | Out-String | Invoke-Expression";

#[derive(Subcommand)]
enum ServiceAction {
    /// Copy ext4win to Program Files, register the service and start it
    Install,
    /// Stop and remove the service
    Uninstall,
    /// Start the service
    Start,
    /// Stop the service (unmounts everything)
    Stop,
    /// Show whether it runs, and its mounts
    Status,
    /// Run the service (used by Windows; in a terminal, serves until Ctrl+C)
    #[command(hide = true)]
    Run,
}

/// What the command line asks for.
pub enum Parsed {
    Command(Args),
    Service(&'static str),
    Completions(clap_complete::Shell),
}

/// Parse a command line (without the program name). Errors (and --help,
/// --version) come back as clap errors, to be printed or rendered.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Parsed, clap::Error> {
    let cli = Cli::try_parse_from(std::iter::once("ext4win".to_string()).chain(args))?;
    let mut a = Args::default();
    let src = |a: &mut Args, s: Source| {
        a.pos.push(s.source);
        a.partition = s.partition;
        a.no_journal = s.no_journal;
    };
    match cli.cmd {
        Cmd::Mount {
            source,
            mountpoint,
            all,
            partition,
            no_journal,
            foreground,
            stop_file,
            follow_symlinks,
            verbose,
            rw,
            sync,
            allow_disk_rw,
            allow_no_journal,
        } => {
            a.cmd = "mount".into();
            a.pos.extend(source);
            a.pos.extend(mountpoint);
            a.all = all;
            a.partition = partition;
            a.no_journal = no_journal;
            a.foreground = foreground;
            a.stop_file = stop_file;
            a.follow_symlinks = follow_symlinks;
            a.verbose = verbose;
            a.rw = rw;
            a.sync_writes = sync;
            a.allow_disk_rw = allow_disk_rw;
            a.allow_no_journal = allow_no_journal;
        }
        Cmd::Umount { target } => {
            a.cmd = "umount".into();
            a.pos.push(target);
        }
        Cmd::Mounts => a.cmd = "mounts".into(),
        Cmd::List => a.cmd = "list".into(),
        Cmd::Info { src: s } => {
            a.cmd = "info".into();
            src(&mut a, s);
        }
        Cmd::Verify { src: s } => {
            a.cmd = "verify".into();
            src(&mut a, s);
        }
        Cmd::Ls { src: s, path } => {
            a.cmd = "ls".into();
            src(&mut a, s);
            a.pos.push(path);
        }
        Cmd::Cat { src: s, path } => {
            a.cmd = "cat".into();
            src(&mut a, s);
            a.pos.push(path);
        }
        Cmd::Completions { shell } => return Ok(Parsed::Completions(shell)),
        Cmd::Service { action } => {
            return Ok(Parsed::Service(match action {
                ServiceAction::Install => "install",
                ServiceAction::Uninstall => "uninstall",
                ServiceAction::Start => "start",
                ServiceAction::Stop => "stop",
                ServiceAction::Status => "status",
                ServiceAction::Run => "run",
            }))
        }
    }
    Ok(Parsed::Command(a))
}

/// Print the top-level help (for `ext4win` without arguments).
pub fn print_help() {
    let _ = Cli::command().print_help();
}

/// Write the completion script for `shell` to stdout.
pub fn print_completions(shell: clap_complete::Shell) {
    clap_complete::generate(shell, &mut Cli::command(), "ext4win", &mut std::io::stdout());
}
