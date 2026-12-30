// Copyright (c) 2026 Pacific Northwest Software, Inc.
// This source code is licensed under the MIT license found in the
// LICENSE file in the root directory of this source tree.

using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Net.Mail;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using Microsoft.Extensions.Configuration;
using System.Reflection;
using System.Text.RegularExpressions;

Directory.SetCurrentDirectory(AppContext.BaseDirectory);

// Format and parse with the invariant culture everywhere. Log timestamps, log file names (and
// the dates their 90-day cleanup reads back), and the expiry stored in Windows firewall rules all
// use .NET format strings, in which ':' is the culture's time separator and 'yyyy' is the year in
// the culture's calendar. On a Finnish or Thai system those differ, which once left Windows grants
// that the sweeper could never parse, and so never removed.
System.Globalization.CultureInfo.DefaultThreadCurrentCulture = System.Globalization.CultureInfo.InvariantCulture;
System.Globalization.CultureInfo.CurrentCulture = System.Globalization.CultureInfo.InvariantCulture;

// Handle informational flags before anything starts. Without this every argument was silently
// ignored and the service ran regardless, so `MFAService --version` -- an entirely reasonable
// thing for an operator to type -- started a second privileged instance instead of printing a
// version. That is how a duplicate ended up running for the better part of an hour on a test
// host, sweeping firewall rules alongside the real service.
if (args.Length > 0)
{
    var probeAsm   = Assembly.GetExecutingAssembly();
    var probeVer   = probeAsm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
                     ?? probeAsm.GetName().Version?.ToString(3) ?? "unknown";

    switch (args[0].ToLowerInvariant())
    {
        case "--version":
        case "-v":
            Console.WriteLine($"MFAService {probeVer}");
            return 0;

        case "--help":
        case "-h":
        case "-?":
            Console.WriteLine("MFAService - privileged firewall service for MFA Firewall Knocker.");
            Console.WriteLine();
            Console.WriteLine("Started by the service manager with no arguments; it is not meant to be");
            Console.WriteLine("run by hand while the service is running.");
            Console.WriteLine();
            Console.WriteLine("  --version, -v   print version and exit");
            Console.WriteLine("  --help,    -h   print this message and exit");
            return 0;

        default:
            Console.Error.WriteLine($"MFAService: unrecognized argument '{args[0]}'. Try --help.");
            return 2;
    }
}

var builder = Host.CreateApplicationBuilder(args);
ConfigFiles.UseAppSettingsJsonOnly(builder.Configuration);   // see Shared/ConfigFiles.cs
ServiceLogger.SetMinLevel(builder.Configuration["Logging:AppMinLevel"]);

var _asm = Assembly.GetExecutingAssembly();
var _ver = _asm.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion
           ?? _asm.GetName().Version?.ToString(3) ?? "unknown";
ServiceLogger.Log($"MFAService v{_ver} starting...");

builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MFA Service";
});
// Required for systemd units declaring Type=notify. Without it the service never sends
// READY=1, so systemd waits out its full start timeout and then marks the unit failed --
// the documented Linux install could not work. Both calls are no-ops off their own platform.
builder.Services.AddSystemd();
builder.Services.AddHostedService<FirewallWorkerService>();
builder.Services.AddHostedService<DatabaseLockService>();
builder.Services.AddHostedService<CertificateMonitorService>();

await builder.Build().RunAsync();

// Not a hard-coded 0: a background service that faulted sets Environment.ExitCode to 1 before
// the host shuts down, and returning a literal here would discard that and report success.
return Environment.ExitCode;

// ---------------------------------------------------------------------------
// Logger: writes to console + daily rotating log file
// ---------------------------------------------------------------------------
public enum LogSeverity { Debug, Info, Warning, Error }

// Set once this process owns the IPC endpoint - the named pipe on Windows, the unix socket on
// Linux. Everything that touches shared state waits for it.
//
// A second instance cannot own the endpoint, and its output goes to whatever console launched it
// rather than to journald or the Event Log, so any work it does is both redundant and invisible
// where an operator would look for it. A duplicate that swept firewall rules on its own cadence
// is exactly what made a real incident hard to read: removals appeared in the shared log file
// with no matching line in journald. So a duplicate now does nothing at all until it owns the
// endpoint, and if it never does, it never acts.
internal static class IpcOwnership
{
    private static readonly TaskCompletionSource _claimed =
        new(TaskCreationOptions.RunContinuationsAsynchronously);

    public static Task Claimed => _claimed.Task;
    public static void MarkClaimed() => _claimed.TrySetResult();

    // How long a waiter should hold off before acting anyway.
    //
    // Waiting forever was wrong. On Windows the claim retries indefinitely -- a squatted pipe
    // name, or LSA unable to resolve the gMSA during a domain-controller outage -- and a sweeper
    // blocked on that stops expiring rules that are already open. An unprivileged local user who
    // squats the pipe across a service restart could hold every existing grant open indefinitely,
    // turning a fail-closed design fail-open for standing rules. The same argument applies to
    // certificate-expiry alerts, where silence means an eventual total lockout.
    //
    // A duplicate doing either is redundant but harmless: removing an expired rule is idempotent,
    // and a second expiry warning is noise. Rules that never expire, and warnings that never
    // arrive, are not. So bound the wait rather than making it absolute.
    public static readonly TimeSpan MaxWait = TimeSpan.FromMinutes(2);
}

internal static class ServiceLogger
{
    internal static string LogDirectory { get; set; } = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
        ? @"C:\ProgramData\MFAAuth\Logs"
        : @"/var/log/mfa-auth";

    private static readonly object _lock = new();
    private static LogSeverity _minLevel = LogSeverity.Info;

    public static void SetMinLevel(string? level) =>
        _minLevel = level?.ToLowerInvariant() switch
        {
            "debug"            => LogSeverity.Debug,
            "warning" or "warn"=> LogSeverity.Warning,
            "error"            => LogSeverity.Error,
            _                  => LogSeverity.Info
        };

    public static void Debug(string message)   => Write(message, LogSeverity.Debug);
    public static void Log(string message)     => Write(message, LogSeverity.Info);
    public static void Warn(string message)    => Write(message, LogSeverity.Warning);
    public static void Error(string message)   => Write(message, LogSeverity.Error);

    private static void Write(string message, LogSeverity level)
    {
        if (level < _minLevel) return;

        message = SanitizeForLog(message);

        string tag = level switch
        {
            LogSeverity.Debug   => "DEBUG",
            LogSeverity.Warning => "WARN",
            LogSeverity.Error   => "ERROR",
            _                   => "INFO"
        };

        string entry = $"[{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC] [{tag}] {message}";
        Console.WriteLine(entry);
        try
        {
            if (!Directory.Exists(LogDirectory))
                Directory.CreateDirectory(LogDirectory);
            string path = Path.Combine(LogDirectory, $"mfaservice_{DateTime.UtcNow:yyyy-MM-dd}.log");
            lock (_lock)
            {
                DeleteExpiredLogs("mfaservice_");
                var writer = DailyWriter(path);
                try
                {
                    // MFAAdmin, or a second MFAService instance starting up, may have appended
                    // since; write at the current end.
                    writer.BaseStream.Seek(0, SeekOrigin.End);
                    writer.WriteLine(entry);
                }
                catch
                {
                    // The held file went wrong (truncated, say). Drop it, so the next line goes back
                    // through the checks and a fresh open instead of failing for the rest of the day.
                    var held = _dailyWriter;
                    _dailyWriter = null;   // first: Dispose flushes, and can throw again
                    try { held?.Dispose(); } catch { }
                    throw;
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[LOG ERROR] Could not write to log file: {ex.Message}");
        }
    }

    // The web account can create files in the log directory, so before the first write to each
    // day's file make sure it is this process's own (see Shared/PrivilegedLogFile.cs), then keep
    // that file open and write through the handle for the rest of the day. Reopening it by name for
    // each line would follow whatever is at the name by then: if the file were removed during the
    // day, the web account could put a link there. Caller holds _lock. If it throws, this entry
    // goes to the console only and the next write tries again.
    private static string? _dailyRequested;
    private static StreamWriter? _dailyWriter;
    private static string? _pendingLogFileNote;

    // The latest note about the log file (something set aside, a non-sticky directory), once: a
    // planted file means the web account is misbehaving, which should not be visible only in a log
    // it can see and crowd.
    internal static string? TakeLogFileNote()
    {
        lock (_lock)
        {
            var note = _pendingLogFileNote;
            _pendingLogFileNote = null;
            return note;
        }
    }
    private static StreamWriter DailyWriter(string path)
    {
        if (path == _dailyRequested && _dailyWriter != null) return _dailyWriter;
        _dailyWriter?.Dispose();
        _dailyWriter = null;
        // Checked, opened without following a link, and checked again through the handle; see
        // Shared/PrivilegedLogFile.cs. Falls back to a uniquely named file rather than stop logging.
        var (stream, _, note) = PrivilegedLogFile.Open(path);
        var writer = new StreamWriter(stream, new UTF8Encoding(false)) { AutoFlush = true };
        if (note != null)
        {
            writer.WriteLine($"[{DateTime.UtcNow:yyyy-MM-dd HH:mm:ss} UTC] [WARN] [SECURITY] Log file: {SanitizeForLog(note)}");
            _pendingLogFileNote = note;   // emailed by the sweeper's next pass
        }
        _dailyRequested = path;
        _dailyWriter = writer;
        return writer;
    }

    // Daily files are kept for LogRetentionDays, then deleted by the first write of a new UTC day.
    // Dated by file name rather than mtime, so a touched or copied old file still ages out.
    private const int LogRetentionDays = 90;
    private static DateTime _lastRetentionSweepDay = DateTime.MinValue;

    // Caller holds _lock. A failure is only reported to the console, so it never blocks the log write.
    private static void DeleteExpiredLogs(string prefix)
    {
        var today = DateTime.UtcNow.Date;
        if (_lastRetentionSweepDay == today) return;
        _lastRetentionSweepDay = today;
        try
        {
            foreach (var file in Directory.EnumerateFiles(LogDirectory, prefix + "*.log"))
            {
                // The date is the first 10 characters after the prefix; a fallback file adds a suffix.
                string rest = Path.GetFileNameWithoutExtension(file).Substring(prefix.Length);
                string datePart = rest.Length >= 10 ? rest[..10] : rest;
                if (DateTime.TryParseExact(datePart, "yyyy-MM-dd", System.Globalization.CultureInfo.InvariantCulture,
                        System.Globalization.DateTimeStyles.None, out var day)
                    && day < today.AddDays(-LogRetentionDays))
                {
                    // Each on its own: one the web account holds open (Windows) must not stop the rest.
                    try { File.Delete(file); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                    { Console.WriteLine($"[LOG ERROR] Could not remove expired log file {Path.GetFileName(file)}: {ex.Message}"); }
                }
            }
        }
        catch (Exception ex)
        {
            Console.WriteLine($"[LOG ERROR] Could not remove expired log files: {ex.Message}");
        }
    }

    // Strips control characters to prevent log injection (ANSI escape sequences,
    // NUL bytes, carriage returns). Newlines and tabs are kept so multi-line
    // exception traces stay readable; attacker-controlled IPC input cannot contain
    // a newline (the pipe reader stops at '\n'), so this is not a log-forging vector.
    private static string SanitizeForLog(string raw)
    {
        if (string.IsNullOrEmpty(raw)) return raw;
        var sb = new StringBuilder(raw.Length);
        foreach (char c in raw)
        {
            if (c == '\n' || c == '\t' || (c >= 32 && c <= 126)) sb.Append(c);
            else sb.Append('?');
        }
        return sb.ToString();
    }
}

// -----------------------------------------------------------------------
// FIREWALL WORKER SERVICE
// Runs the IPC server and the firewall rule sweeper in parallel.
// Must run as LocalSystem (Windows) or root (Linux).
// -----------------------------------------------------------------------
public class FirewallWorkerService : BackgroundService
{
    private readonly IConfiguration _config;
    private readonly string _rulePrefix;
    private readonly string _chain;
    private readonly IFirewallCommands _commands;
    private readonly object _firewallLock = new();
    private readonly bool _loginNotice;

    // Hard ceiling on BouncerConfig:ExpirationHours. Deliberate multi-day windows are still
    // possible, but a misconfiguration cannot leave rules in the firewall indefinitely.
    private const int MaxExpirationHours = 48;

    // Bounds on BouncerConfig:Ipv6GrantPrefixLength -- how much of the client's IPv6 address is
    // widened into the grant, rather than matching the exact /128 host address. IPv6 privacy
    // addresses (RFC 4941) and cellular carriers commonly rotate the host suffix within the same
    // /64 without any user action, which would otherwise strand an already-open grant against a
    // suffix that's already changed by the next request. /64 is the loosest allowed value because
    // it's the actual on-link prefix in the near-universal SLAAC case -- widening further would
    // start trusting address bits that don't correspond to "the same physical link", which is not
    // what this is for. /128 (the default) is the exact-host behavior, matching IPv4 grants.
    // IPv4 is deliberately not covered by this: CGNAT rotation is a different, unsolved problem
    // (see the roaming design notes), and a /24-equivalent IPv4 widening would trust far more
    // addresses per grant than the IPv6 case does.
    private const int MinIpv6GrantPrefixLength = 64;
    private const int MaxIpv6GrantPrefixLength = 128;

    public FirewallWorkerService(IConfiguration config) : this(config, new SystemFirewallCommands()) { }

    internal FirewallWorkerService(IConfiguration config, IFirewallCommands commands)
    {
        _config = config;
        _rulePrefix = ValidateRulePrefix(config["BouncerConfig:RulePrefix"] ?? "MFA_Temp_");
        _chain = ValidateChain(config["BouncerConfig:IptablesChain"]);
        _commands = commands;
        _loginNotice = ReadLoginNotice(config["LoginNotice:SendEmail"]);
    }

    // LoginNotice:SendEmail, read once at startup. A value that is not true/false is reported
    // and treated as off: read per request, it threw after the ports had opened, so the grant
    // stood while MFAWeb was told it had failed (0.7.0 audit).
    internal static bool ReadLoginNotice(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        if (bool.TryParse(value.Trim(), out bool on)) return on;
        ServiceLogger.Warn($"[CONFIG] LoginNotice:SendEmail must be true or false; '{value}' is neither, " +
                           "so sign-in emails are off.");
        return false;
    }

    // BouncerConfig:IptablesChain (Linux): the iptables/ip6tables chain new grants are written to.
    // Absent or empty means INPUT. Another chain must already exist in both tables, with a jump
    // to it from INPUT ahead of the host's blocking rules; MFAService never creates or links it.
    // Grants are read back from every chain (LinuxIptables.ListAllArguments), so this setting
    // only decides where new ones go. Refusing to start on an invalid name matches RulePrefix:
    // the value reaches iptables.
    internal static string ValidateChain(string? configured)
    {
        string? chain = LinuxIptables.ValidateChain(configured);
        if (chain != null) return chain;
        string message = "[CONFIG] BouncerConfig:IptablesChain must be an iptables chain name: letters, digits, '_' and '-', " +
                         "not starting with '-', 28 characters at most, and not FORWARD or OUTPUT. Refusing to start.";
        ServiceLogger.Error(message);
        throw new InvalidOperationException(message);
    }

    // Linux, at startup: report a configured chain that is missing, reachable from FORWARD or
    // OUTPUT (every grant then fails; see LinuxIptables.ChainProblem, checked again per grant), or
    // not reachable from INPUT (grants are written but open nothing). Reported, not fatal: a
    // firewall restore may still be running, and the sweeper must keep expiring grants either way.
    internal void CheckLinuxChain()
    {
        if (_chain == LinuxIptables.DefaultChain) return;
        ServiceLogger.Log($"[CONFIG] New grants go into the '{_chain}' chain (BouncerConfig:IptablesChain).");
        foreach (string table in LinuxIptables.Tables)
        {
            string listing;
            try { listing = _commands.Iptables(table, LinuxIptables.ListAllArguments); }
            catch (Exception ex)
            {
                ServiceLogger.Error($"[CONFIG] {table}: could not list the rules to check chain '{_chain}': {ex.Message}");
                continue;
            }
            string? problem = LinuxIptables.ChainProblem(listing, _chain);
            if (problem != null)
                ServiceLogger.Error($"[CONFIG] {table}: {problem}. Grants will fail until this is fixed.");
            else if (!LinuxIptables.ReachableFromInput(listing, _chain))
                ServiceLogger.Warn($"[CONFIG] {table}: INPUT does not jump to '{_chain}', directly or through another chain. " +
                                   "Grants written there open nothing.");
        }
    }

    // RulePrefix is validated rather than escaped. It reaches single-quoted PowerShell, the
    // iptables --comment, and the patterns that read rules back, and a quote breaks each one
    // differently. On Linux the failure was silent: grants were created under a name the
    // sweeper could never match, so they were never removed. Refusing to start is the safe outcome
    // for a config error that would otherwise turn time-limited grants into standing ones.
    private static readonly Regex RulePrefixPattern = new(@"^[A-Za-z0-9 _.-]{1,64}\z");

    private static readonly Regex PlainEmailPattern = new(@"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\z");

    internal static string ValidateRulePrefix(string prefix)
    {
        if (RulePrefixPattern.IsMatch(prefix)) return prefix;
        string message = "[CONFIG] BouncerConfig:RulePrefix may contain only letters, digits, space, '_', '.' " +
                         "and '-' (1-64 characters). Refusing to start rather than create rules the sweeper cannot remove.";
        ServiceLogger.Error(message);
        throw new InvalidOperationException(message);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        ServiceLogger.Log("[WORKER] Firewall Worker Service starting...");
        try
        {
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                CheckLinuxChain();
            else if (_chain != LinuxIptables.DefaultChain)
                ServiceLogger.Warn("[CONFIG] BouncerConfig:IptablesChain applies on Linux only; ignored on Windows.");

            var ipc     = RunIpcServerAsync(stoppingToken);
            var sweeper = RunSweeperAsync(stoppingToken);

            // Deliberately not Task.WhenAll: it does not surface a fault until every task has
            // completed, and the sweeper runs until shutdown. An IPC server that died during
            // startup would therefore fail silently -- nothing logged, the service still
            // reporting healthy to the SCM, and nobody able to open a firewall port until a
            // human noticed. Observe whichever finishes first so the fault propagates, the
            // service stops, and SCM recovery can act on it.
            var finished = await Task.WhenAny(ipc, sweeper);
            await finished;

            await Task.WhenAll(ipc, sweeper);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            ServiceLogger.Error($"[WORKER] Fatal error - service stopping: {ex}");

            // A background-service fault stops the host gracefully, so the process would
            // otherwise exit 0 and report to systemd, the SCM and any monitoring that it stopped
            // normally. It did not. This is read back by the entry point, which returns it rather
            // than a hard-coded 0.
            Environment.ExitCode = 1;
            throw;
        }
        ServiceLogger.Log("[WORKER] Firewall Worker Service stopped.");
    }

    // -----------------------------------------------------------------------
    // IPC SERVER
    // -----------------------------------------------------------------------
    private async Task RunIpcServerAsync(CancellationToken stoppingToken)
    {
        ServiceLogger.Log("[IPC] Server starting...");
        if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            await RunWindowsPipeServerAsync(stoppingToken);
        else
#pragma warning disable CA1416 // Validate platform compatibility
            await RunUnixSocketServerAsync(stoppingToken);
#pragma warning restore CA1416 // Validate platform compatibility
        ServiceLogger.Log("[IPC] Server stopped.");
    }

    [SupportedOSPlatform("windows")]
    private async Task RunWindowsPipeServerAsync(CancellationToken stoppingToken)
    {
        string? gmsaName = _config["FirewallService:GmsaAccount"];
        if (string.IsNullOrEmpty(gmsaName))
        {
            throw new Exception("gMSA account name not found in configuration.");
        }

        // Built inside the retry loop, not here. Translating the gMSA NTAccount to a SID goes to
        // LSA, which throws IdentityNotMappedException when the domain controller is not yet
        // reachable -- routine on a cold boot. Constructing this outside the retry made a
        // transient netlogon delay a permanent, unlogged IPC outage.
        PipeSecurity BuildPipeSecurity()
        {
            var localSystem = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var security = new PipeSecurity();

            // MFAWeb reads this owner back after connecting and refuses to send anything if it is
            // not a privileged SID (see IpcFirewallClient.SendViaPipeAsync). Set it explicitly
            // rather than relying on the creating token's default owner, which is not
            // contractually S-1-5-18 and can be BUILTIN\Administrators depending on token
            // settings.
            security.SetOwner(localSystem);

            // ACL: LocalSystem gets full control; gMSA (MFAWeb) gets read/write only.
            security.AddAccessRule(new PipeAccessRule(
                localSystem,
                PipeAccessRights.FullControl, AccessControlType.Allow));
            // ReadWrite here is load-bearing beyond the obvious. PipeAccessRights.Read includes
            // ReadPermissions (READ_CONTROL), which is what allows MFAWeb to read the owner SID
            // above. Narrowing this to ReadData|WriteData would silently break the client's
            // identity check.
            security.AddAccessRule(new PipeAccessRule(
                new NTAccount(gmsaName),
                PipeAccessRights.ReadWrite,
                AccessControlType.Allow));

            // Local clients only. A named pipe is also reachable over SMB, where the gMSA's allow
            // rule above would match a network logon of the same account; MFAWeb always connects
            // locally, so refuse every network logon outright. Deny rules sort ahead of allow rules.
            security.AddAccessRule(new PipeAccessRule(
                new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl,
                AccessControlType.Deny));

            return security;
        }

        ServiceLogger.Debug($"[IPC] Claiming pipe name for gMSA '{gmsaName}'...");

        // Claim the name before serving anything. See ClaimPipeNameAsync.
        var claimed = await ClaimPipeNameAsync(BuildPipeSecurity, stoppingToken);
        if (claimed is null) return;   // cancelled while retrying

        var (firstInstance, security) = claimed.Value;

        var instances = new List<NamedPipeServerStream> { firstInstance };
        try
        {
            for (int i = 1; i < PipeInstanceCount; i++)
                instances.Add(CreatePipeInstance(security, firstInstance: false));

            ServiceLogger.Log($"[IPC] Server listening on {PipeInstanceCount} pipe instances.");
            IpcOwnership.MarkClaimed();
            await Task.WhenAll(instances.Select(inst => ServePipeInstanceAsync(inst, stoppingToken)));
        }
        finally
        {
            foreach (var inst in instances)
            {
                try { inst.Dispose(); } catch { /* shutting down */ }
            }
        }
    }

    // A fixed pool of long-lived instances rather than one created per connection. Two reasons:
    //
    //   * The name must never be released. The old create/serve/dispose loop allowed the live
    //     instance count to reach zero between iterations, and an unprivileged local process that
    //     wins that gap owns "MFAFirewallPipe" -- at which point MFAWeb connects to it instead.
    //   * FILE_FLAG_FIRST_PIPE_INSTANCE only succeeds when no instance exists, so exactly one
    //     instance can carry it, and that instance has to stay alive for the claim to mean
    //     anything.
    //
    // The pool also bounds concurrency, which the previous fire-and-forget loop did not. Requests
    // shell out to PowerShell and take several seconds, so this is the ceiling on simultaneous
    // firewall operations; it is sized well above the load a human-driven gate produces.
    private const int PipeInstanceCount = 8;
    private const string PipeName = "MFAFirewallPipe";

    [SupportedOSPlatform("windows")]
    private static NamedPipeServerStream CreatePipeInstance(PipeSecurity security, bool firstInstance)
    {
        var options = PipeOptions.Asynchronous;
        if (firstInstance) options |= PipeOptions.FirstPipeInstance;

        return NamedPipeServerStreamAcl.Create(
            PipeName,
            PipeDirection.InOut,
            // Must match across every instance of the same name; the first instance fixes it.
            PipeInstanceCount,
            PipeTransmissionMode.Byte,
            options,
            inBufferSize: 0,
            outBufferSize: 0,
            security);
    }

    // FILE_FLAG_FIRST_PIPE_INSTANCE fails if the name already exists, which is exactly the point:
    // it converts a silent interception (a squatter created the pipe before us, MFAWeb connects to
    // them and hands over provisioning tokens) into a loud startup failure.
    //
    // Retry with backoff rather than exiting. The squatting process may be short-lived, and a
    // service that refuses to start for good would hand any unprivileged local account a way to
    // stop anyone from being granted access. Note what does NOT happen while this service is
    // down: firewall rules are untouched, so the standing block stays and the protected port
    // stays closed, and any MFA rules already open stay open because nothing is sweeping them.
    // The failure is loss of grant and expiry, not loss of protection. Alert once, then keep
    // trying quietly.
    [SupportedOSPlatform("windows")]
    private async Task<(NamedPipeServerStream Pipe, PipeSecurity Security)?> ClaimPipeNameAsync(
        Func<PipeSecurity> buildSecurity, CancellationToken ct)
    {
        var delay    = TimeSpan.FromSeconds(2);
        var maxDelay = TimeSpan.FromMinutes(5);
        bool alerted = false;

        while (!ct.IsCancellationRequested)
        {
            try
            {
                // Both steps are inside the try: building the descriptor resolves the gMSA
                // through LSA and can fail independently of the pipe name being taken.
                var security = buildSecurity();
                var pipe = CreatePipeInstance(security, firstInstance: true);
                if (alerted)
                {
                    ServiceLogger.Log($"[IPC] Pipe name '{PipeName}' claimed after earlier failure.");

                    // Close the loop. Sending an alert that the service cannot accept requests and
                    // then never saying it recovered leaves an operator to guess, or to go and
                    // check by hand.
                    SendIpcAlert(
                        $"MFA Firewall: IPC server recovered on {Environment.MachineName}",
                        $"MFAService has claimed the named pipe '{PipeName}' on {Environment.MachineName} " +
                        "and is accepting requests again. Firewall rules can be opened normally.\n\n" +
                        "This follows an earlier alert about the endpoint being unavailable. No action needed.");
                }
                return (pipe, security);
            }
            catch (Exception ex)
            {
                // Distinguish the causes. Reporting a domain-controller hiccup as an attempted
                // interception sends operations chasing an attacker that does not exist, and
                // reporting a squat as a config problem does the reverse.
                bool identityProblem = ex is IdentityNotMappedException or SystemException and not IOException and not UnauthorizedAccessException;

                string subject, detail;
                if (identityProblem)
                {
                    subject = $"MFA Firewall: MFAService cannot resolve its service account on {Environment.MachineName}";
                    detail  = "MFAService cannot resolve the account in FirewallService:GmsaAccount, so its IPC " +
                              "server has not started and no firewall rules can be opened. A domain controller " +
                              "being briefly unreachable after a reboot is the usual cause. It keeps retrying and " +
                              $"recovers on its own.\n\n{ex.GetType().Name}: {ex.Message}";
                    ServiceLogger.Error(
                        $"[IPC] Could not build pipe security ({ex.GetType().Name}: {ex.Message}). " +
                        "The service account may not be resolvable yet - retrying.");
                }
                else
                {
                    subject = $"MFA Firewall: IPC pipe name held by another process on {Environment.MachineName}";
                    detail  = $"Another process on {Environment.MachineName} owns the named pipe '{PipeName}', so " +
                              "MFAService cannot accept requests and no firewall rules will be opened. It keeps " +
                              "retrying and recovers on its own once the name is free.\n\n" +
                              $"{ex.GetType().Name}: {ex.Message}\n\n" +
                              "Usual causes are MFAService.exe started by hand from an elevated console, or a " +
                              "duplicate service. If neither applies, find out which process holds the pipe - an " +
                              "unprivileged process holding it is an attempt to intercept IPC traffic.";
                    ServiceLogger.Error(
                        $"[IPC] Could not claim pipe name '{PipeName}' ({ex.GetType().Name}: {ex.Message}). " +
                        "Another process already holds it - the service will not accept requests until it is released.");
                }

                // Only consume the one-shot flag if the mail actually went out. SMTP is commonly
                // unreachable in exactly the situations that trigger this, and an alert that is
                // marked sent but never delivered is worse than no alert at all.
                if (!alerted) alerted = SendIpcAlert(subject, detail);

                try { await Task.Delay(delay, ct); }
                catch (OperationCanceledException) { return null; }

                delay = TimeSpan.FromTicks(Math.Min(delay.Ticks * 2, maxDelay.Ticks));
            }
        }
        return null;
    }

    // Serves one instance for the process lifetime, reusing it via Disconnect() rather than
    // disposing and recreating. Disposing would let the live instance count drop and, if every
    // instance closed at once, release the name.
    [SupportedOSPlatform("windows")]
    private async Task ServePipeInstanceAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        while (!ct.IsCancellationRequested)
        {
            try
            {
                await pipe.WaitForConnectionAsync(ct);
            }
            catch (OperationCanceledException) { return; }
            catch (Exception ex)
            {
                // A client that connects and aborts before we call WaitForConnectionAsync leaves
                // the instance in a state where every later accept fails with ERROR_NO_DATA until
                // it is disconnected. Without this, one aborted connect retires an instance for
                // the life of the process and the pool erodes silently to zero.
                ServiceLogger.Warn($"[IPC] Accept failed: {ex.GetType().Name}: {ex.Message}");
                try { pipe.Disconnect(); } catch { /* was not connected */ }

                // Do not spin if the instance is in a bad state.
                try { await Task.Delay(TimeSpan.FromSeconds(1), ct); }
                catch (OperationCanceledException) { return; }
                continue;
            }

            ServiceLogger.Debug("[IPC] Client connected.");
            try
            {
                await HandlePipeConnectionAsync(pipe, ct);
            }
            finally
            {
                // DisconnectNamedPipe is abortive: it discards anything the client has not read
                // yet. The pre-pool code disposed the handle instead, which closes gracefully and
                // lets the client drain, so reusing instances without draining first would
                // truncate responses -- silently turning a firewall rule that WAS opened into a
                // reported failure, or losing a freshly minted provisioning token after the old
                // one had already been burned.
                //
                // PipeStream.Flush is documented as a no-op, so it provides nothing here.
                // WaitForPipeDrain is the real primitive. Bound it: only the gMSA and SYSTEM can
                // connect at all, but a hung client must not pin an instance indefinitely.
                try
                {
                    await Task.Run(() => pipe.WaitForPipeDrain(), ct)
                              .WaitAsync(TimeSpan.FromSeconds(5), ct);
                }
                catch { /* client vanished or never drained - disconnect anyway */ }

                // Return the instance to the listening state for the next client.
                try { pipe.Disconnect(); } catch { /* already gone */ }
            }
        }
    }

    private bool SendIpcAlert(string subject, string body) => SendAlert("IPC", subject, body);

    private bool SendAlert(string monitor, string subject, string body)
        => ServiceMail.SendToAdmin(_config, monitor, subject, body + $"\n\n-- MFAService {monitor} monitor");

    [SupportedOSPlatform("linux")]
    private async Task RunUnixSocketServerAsync(CancellationToken stoppingToken)
    {
        const string socketPath = "/run/mfafirewall.sock";
        const string lockPath   = "/run/mfafirewall.lock";

        // Single-instance guard, the Linux counterpart to FirstPipeInstance on Windows.
        //
        // The previous code deleted the socket unconditionally and then bound, so a second
        // instance would unlink the first one's socket and take over the path -- leaving two
        // privileged services both sweeping firewall rules and both able to write the user store,
        // with clients reaching whichever bound last. Not hypothetical: it happened on a test host
        // when the binary was run by hand while the service was up.
        //
        // Two mechanisms are needed, because neither is sufficient alone:
        //
        //   * A socket file outlives the process that created it. After a crash the path still
        //     blocks bind() while nothing is listening, so the file's presence proves nothing
        //     about liveness and cannot simply be trusted or simply be deleted. Hence the probe:
        //     a refused connection means debris, a successful one means a live owner.
        //   * The probe alone leaves a race. Two instances can both find the socket stale, both
        //     unlink, and both bind -- and the second unlink removes the *first's live socket*,
        //     reproducing the takeover this is meant to prevent.
        //
        // So the probe-and-unlink runs under an exclusive advisory lock. FileShare.None maps to
        // flock on Unix, which the kernel releases when the process dies by any means including
        // SIGKILL -- so unlike the socket file, the lock never needs cleaning up and never
        // wrongly reports a dead instance as alive.
        FileStream? instanceLock = null;
        Socket? listener = null;

        // Single pass: this either takes the endpoint or the process is a duplicate and stops.
        {
            // Three distinct failures, deliberately NOT collapsed into one flag. Holding the lock
            // proves no live MFAService owns the endpoint, so a bind that fails while we hold it
            // is an environment problem -- not a duplicate. Reporting it as one would tell an
            // operator "the running service is unaffected" when nothing is running at all.
            bool duplicate  = false;   // another instance genuinely owns the endpoint
            string? envFail = null;    // we own the claim but could not open the endpoint

            // Hold the lock across probe-unlink-bind so two starting instances cannot both
            // conclude the socket is stale and unlink each other's.
            // 0600: taking the lock needs only an open file, so with the unit's UMask (0027) the
            // file was readable by the mfaipc group -- and the web account could hold the lock
            // while MFAService restarted, making every start look like a duplicate. /run is
            // root-only, so nobody else can create the file first; tighten one an earlier version
            // left behind as well.
            try
            {
                instanceLock = new FileStream(lockPath, new FileStreamOptions
                {
                    Mode = FileMode.OpenOrCreate,
                    Access = FileAccess.ReadWrite,
                    Share = FileShare.None,
                    UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite,
                });
                File.SetUnixFileMode(lockPath, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            }
            catch (IOException)
            {
                duplicate = true;
            }

            if (!duplicate && File.Exists(socketPath))
            {
                try
                {
                    using var probe = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    probe.Connect(new UnixDomainSocketEndPoint(socketPath));
                    duplicate = true;
                }
                catch (SocketException)
                {
                    ServiceLogger.Warn($"[IPC] Removing stale socket {socketPath} left by a previous run.");
                    try { File.Delete(socketPath); }
                    catch (Exception ex) { envFail = $"could not remove the stale socket file ({ex.GetType().Name}: {ex.Message})"; }
                }
            }

            if (!duplicate && envFail is null)
            {
                try
                {
                    var candidate = new Socket(AddressFamily.Unix, SocketType.Stream, ProtocolType.Unspecified);
                    candidate.Bind(new UnixDomainSocketEndPoint(socketPath));
                    candidate.Listen(backlog: 10);
                    listener = candidate;
                }
                catch (SocketException ex)
                {
                    envFail = $"bind failed with {ex.SocketErrorCode} ({ex.Message})";
                }
            }

            // Not a duplicate: we held the lock, so no other instance owns the endpoint. Report it
            // as what it is - the host will not serve IPC and needs attention.
            if (envFail is not null)
            {
                instanceLock?.Dispose();
                instanceLock = null;

                ServiceLogger.Error(
                    $"[IPC] Could not open {socketPath}: {envFail}. No other MFAService instance holds it, " +
                    "so this is an environment problem rather than a duplicate. No firewall rules can be opened.");

                SendIpcAlert(
                    $"MFA Firewall: MFAService cannot open its IPC socket on {Environment.MachineName}",
                    $"MFAService could not open {socketPath} on {Environment.MachineName}: {envFail}.\n\n" +
                    "No other instance holds the endpoint, so this is not a duplicate - the socket path or " +
                    "its directory is the likely cause (permissions, a leftover directory at that path, or " +
                    "a security policy such as AppArmor or SELinux).\n\n" +
                    "No firewall rules can be opened until this is resolved.");

                Environment.ExitCode = 1;
                throw new IOException($"Could not open {socketPath}: {envFail}");
            }

            bool endpointBusy = duplicate;

            if (endpointBusy)
            {
                // Release the lock so the instance that legitimately owns the endpoint is never
                // blocked by this one.
                instanceLock?.Dispose();
                instanceLock = null;

                ServiceLogger.Error(
                    $"[IPC] {socketPath} is already owned by a live process. This instance is a " +
                    "duplicate and is stopping.");

                SendIpcAlert(
                    $"MFA Firewall: duplicate MFAService stopped on {Environment.MachineName}",
                    $"Another MFAService instance is already running on {Environment.MachineName} and owns " +
                    $"{socketPath}, so this one terminated without doing anything.\n\n" +
                    "The running service is unaffected. The usual cause is starting the binary by hand " +
                    "while the service is running.");

                Environment.ExitCode = 1;

                // Stop, rather than retry as the Windows path does. The asymmetry is deliberate
                // and follows from who can hold the endpoint. The socket lives in /run, which
                // only root can write, so a live holder is root -- in practice the real service,
                // which makes this process the duplicate, and a duplicate should go away. On
                // Windows any user can create a pipe name, so a squatter may be unprivileged and
                // exiting for good would let any local account block all future grants; there we
                // retry to reclaim the name when it frees.
                throw new IOException(
                    $"{socketPath} is owned by another live MFAService instance. Stopping this duplicate.");
            }
        }

        if (listener is null) { instanceLock?.Dispose(); return; }   // cancelled while waiting

        IpcOwnership.MarkClaimed();

        // Held until shutdown: releasing it early would let a second instance through.
        using var _instanceLock = instanceLock;

        // 0660: owner rw, group rw, others none. The socket inherits this process's primary
        // group; use Group=mfaipc in the service unit and add MFAWeb to that group.
        File.SetUnixFileMode(socketPath,
            UnixFileMode.UserRead  | UnixFileMode.UserWrite |
            UnixFileMode.GroupRead | UnixFileMode.GroupWrite);

        // Resolve once per service start. Failure rejects all callers without stopping this
        // endpoint owner: the sweeper must keep removing grants even with a bad account setting.
        int expectedUid = ResolveExpectedClientUid();

        try
        {
            while (!stoppingToken.IsCancellationRequested)
            {
                var client = await listener.AcceptAsync(stoppingToken);

                if (expectedUid < 0 || !VerifyPeerUid(client, expectedUid))
                {
                    try { client.Dispose(); } catch { }
                    continue;
                }

                _ = HandleUnixConnectionAsync(client, stoppingToken);
            }
        }
        catch (OperationCanceledException) { }
        finally
        {
            listener.Dispose();
            if (File.Exists(socketPath)) File.Delete(socketPath);
        }
    }

    // struct ucred { pid_t pid; uid_t uid; gid_t gid; } -- three 32-bit fields on every Linux ABI
    // .NET runs on. SOL_SOCKET = 1, SO_PEERCRED = 17.
    private const int SOL_SOCKET  = 1;
    private const int SO_PEERCRED = 17;

    // Defence in depth over the 0660 socket mode: confirm the connecting process really is the
    // MFAWeb account rather than anything else that happens to share the IPC group. Credentials
    // are captured by the kernel at connect() time, so this cannot be raced.
    [SupportedOSPlatform("linux")]
    private static bool VerifyPeerUid(Socket client, int expectedUid)
    {
        try
        {
            Span<byte> cred = stackalloc byte[12];
            int len = client.GetRawSocketOption(SOL_SOCKET, SO_PEERCRED, cred);
            if (len < 12)
            {
                ServiceLogger.Warn($"[IPC] SO_PEERCRED returned {len} bytes - cannot verify peer, rejecting.");
                return false;
            }

            // Deliberately ignoring the pid field: it is racy (pids are reused) and nothing here
            // needs it.
            int uid = BitConverter.ToInt32(cred.Slice(4, 4));
            if (uid == expectedUid) return true;

            ServiceLogger.Warn($"[IPC] Rejected connection from uid {uid}; expected uid {expectedUid}.");
            return false;
        }
        catch (Exception ex)
        {
            ServiceLogger.Warn($"[IPC] Could not read peer credentials ({ex.GetType().Name}: {ex.Message}) - rejecting.");
            return false;
        }
    }

    // Reads FirewallService:GmsaAccount, which on Linux holds the local account MFAWeb runs as.
    // Returns -1 when unset or unresolvable. The accept loop then rejects every connection;
    // it never silently falls back to trusting every member of the socket's group.
    [SupportedOSPlatform("linux")]
    private int ResolveExpectedClientUid()
    {
        var account = _config["FirewallService:GmsaAccount"];
        if (string.IsNullOrWhiteSpace(account))
        {
            ReportInvalidClientAccount("FirewallService:GmsaAccount is not set. Set it to the local MFAWeb account (normally mfaweb).");
            return -1;
        }

        try
        {
            var psi = new ProcessStartInfo("/usr/bin/id")
            {
                ArgumentList = { "-u", account },
                RedirectStandardOutput = true,
                RedirectStandardError  = true,
                UseShellExecute        = false
            };
            using var proc = Process.Start(psi);
            if (proc is null)
                throw new InvalidOperationException("The account lookup process could not be started.");

            string output = proc.StandardOutput.ReadToEnd().Trim();
            proc.WaitForExit(5000);

            if (proc.ExitCode == 0 && int.TryParse(output, out int uid))
            {
                ServiceLogger.Log($"[IPC] Peer verification enabled: only uid {uid} ('{account}') may connect.");
                return uid;
            }

            ReportInvalidClientAccount($"FirewallService:GmsaAccount '{account}' could not be resolved to a uid.");
            return -1;
        }
        catch (Exception ex)
        {
            ReportInvalidClientAccount($"Could not resolve uid for '{account}' ({ex.Message}).");
            return -1;
        }
    }

    private void ReportInvalidClientAccount(string reason)
    {
        string detail = reason + " All IPC clients will be rejected; existing grants will still be swept. " +
            "Correct FirewallService:GmsaAccount and restart MFAService to enable new grants.";
        ServiceLogger.Error($"[IPC] {detail}");
        SendIpcAlert("MFA Firewall: IPC client account invalid - new grants blocked", detail);
    }

    // A local IPC client has no legitimate reason to take longer than this to send one short
    // line. Without a deadline, a client that connects and sends nothing pins its handler until
    // service shutdown; enough of those exhaust the named-pipe instance limit and MFAWeb can no
    // longer reach the service at all. Scoped to the READ only -- request processing shells out
    // to PowerShell and may legitimately be slower.
    private static readonly TimeSpan IpcReadTimeout = TimeSpan.FromSeconds(15);

    [SupportedOSPlatform("windows")]
    // Does NOT dispose the pipe: instances are pooled and reused via Disconnect() by
    // ServePipeInstanceAsync, so that the pipe name is never released. See PipeInstanceCount.
    private async Task HandlePipeConnectionAsync(NamedPipeServerStream pipe, CancellationToken ct)
    {
        {
            // (block retained to keep the body's indentation stable)
            using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            readCts.CancelAfter(IpcReadTimeout);

            try
            {
                ServiceLogger.Debug("[IPC] Handler reading request...");

                // Read until newline — direct bytes, no StreamReader buffering/BOM issues
                const int MaxRequestBytes = 1024;
                var buffer = new List<byte>(256);
                var singleByte = new byte[1];
                while (buffer.Count < MaxRequestBytes)
                {
                    int n = await pipe.ReadAsync(singleByte, readCts.Token);
                    if (n == 0 || singleByte[0] == (byte)'\n') break;
                    if (singleByte[0] != (byte)'\r') buffer.Add(singleByte[0]);
                }
                if (buffer.Count >= MaxRequestBytes)
                {
                    ServiceLogger.Log("[IPC] Request exceeded maximum size - rejected.");
                    byte[] rejection = Encoding.UTF8.GetBytes("ERROR: Request too large\n");
                    await pipe.WriteAsync(rejection, ct);
                    await pipe.FlushAsync(ct);
                    return;
                }

                // Logged once, by ProcessFirewallRequest, after a leading BOM or whitespace is
                // trimmed: logged here first, such a "DB:" request skipped redaction (0.7.0 audit).
                string request = Encoding.UTF8.GetString(buffer.ToArray());

                string response = ProcessFirewallRequest(request);

                byte[] responseBytes = Encoding.UTF8.GetBytes(response + "\n");
                await pipe.WriteAsync(responseBytes, ct);
                await pipe.FlushAsync(ct);
            }
            catch (OperationCanceledException) when (!ct.IsCancellationRequested)
            {
                ServiceLogger.Warn($"[IPC] Connection closed - no complete request within {IpcReadTimeout.TotalSeconds:0}s.");
            }
            catch (Exception ex) { ServiceLogger.Warn($"[IPC] Pipe handler error: {ex.GetType().Name}: {ex.Message}"); }
        }
    }

    private async Task HandleUnixConnectionAsync(Socket socket, CancellationToken ct)
    {
        using var stream = new NetworkStream(socket, ownsSocket: true);

        // Bound the read in BOTH size and time, matching the Windows pipe handler. The previous
        // StreamReader.ReadLineAsync had no size cap, so a client could stream unbounded data
        // with no newline and grow the buffer without limit; and with no deadline a connection
        // that sends nothing pinned the handler until service shutdown.
        using var readCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        readCts.CancelAfter(IpcReadTimeout);

        try
        {
            const int MaxRequestBytes = 1024;
            var buffer = new List<byte>(256);
            var singleByte = new byte[1];
            while (buffer.Count < MaxRequestBytes)
            {
                int n = await stream.ReadAsync(singleByte, readCts.Token);
                if (n == 0 || singleByte[0] == (byte)'\n') break;
                if (singleByte[0] != (byte)'\r') buffer.Add(singleByte[0]);
            }

            if (buffer.Count >= MaxRequestBytes)
            {
                ServiceLogger.Log("[IPC] Request exceeded maximum size - rejected.");
                await stream.WriteAsync(Encoding.UTF8.GetBytes("ERROR: Request too large\n"), ct);
                await stream.FlushAsync(ct);
                return;
            }

            // Strip a leading UTF-8 BOM. A StreamWriter constructed with Encoding.UTF8 emits one
            // before the first write, and reading raw bytes (unlike StreamReader) does not
            // silently discard it -- the BOM would land inside the first field and every IP would
            // fail to parse. Defensive: the writers no longer emit one, but an older or
            // third-party client may.
            if (buffer.Count >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
                buffer.RemoveRange(0, 3);

            string request  = Encoding.UTF8.GetString(buffer.ToArray());
            string response = ProcessFirewallRequest(request);

            // Raw bytes, matching the Windows pipe handler: Encoding.UTF8.GetBytes does not
            // prepend a BOM, whereas a StreamWriter over Encoding.UTF8 does.
            await stream.WriteAsync(Encoding.UTF8.GetBytes(response + "\n"), ct);
            await stream.FlushAsync(ct);
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            ServiceLogger.Warn($"[IPC] Connection closed - no complete request within {IpcReadTimeout.TotalSeconds:0}s.");
        }
        catch (Exception ex) { ServiceLogger.Log($"[IPC] Unix handler error: {ex.Message}"); }
    }

    // Request format: "IP|Username" or "DB:COMMAND|..."
    internal string ProcessFirewallRequest(string? request)
    {
        if (string.IsNullOrWhiteSpace(request))
            return "ERROR: Empty request";

        // MFAWeb sends neither, but a request with a leading BOM or whitespace before "DB:" would
        // otherwise skip the DB: redaction below and be logged with its arguments (0.7.0 audit).
        request = request.TrimStart('\uFEFF', ' ', '\t', '\r', '\n');
        ServiceLogger.Log($"[IPC] Request received: {RedactRequest(request)}");

        // Route database write commands to DatabaseLockService
        if (request.StartsWith("DB:", StringComparison.OrdinalIgnoreCase))
            return DatabaseLockService.ProcessDbRequest(request.Substring(3));

        var sw = System.Diagnostics.Stopwatch.StartNew();
        var parts = request.Split('|');

        // STRICT ENFORCEMENT: Only accept exactly 2 parameters from the Web App.
        if (parts.Length != 2)
        {
            // Warn rather than stay silent. MFAWeb never sends a malformed request, so one
            // arriving means something else reached the IPC endpoint - worth being visible to
            // anyone watching for that, even though the request is rejected here regardless.
            ServiceLogger.Warn($"[IPC] Rejected malformed request ({parts.Length} field(s), expected 2).");
            return "ERROR: Invalid request format. Expected 'IP|Username'";
        }

        string ip = parts[0].Trim();
        string username = parts[1].Trim();

        // 1. READ CONFIG (The Absolute Source of Truth)
        var allowedPorts = _config.GetSection("BouncerConfig:AllowedPorts").Get<string[]>() ?? Array.Empty<string>();
        int expirationHours = _config.GetValue<int>("BouncerConfig:ExpirationHours", 1);

        if (allowedPorts.Length == 0)
        {
            ServiceLogger.Warn("[IPC] SECURITY WARNING: No AllowedPorts configured in BouncerConfig.");
            return "ERROR: Server misconfiguration.";
        }

        // 2. VALIDATE INPUTS
        //
        // IPAddress.TryParse accepts an IPv6 zone ID ("%...", RFC 4007) with arbitrary characters
        // and silently drops it in ToString() rather than validating it -- so a crafted zone ID
        // like "2001:db8::1%$(id)" could survive into the privileged firewall command built below.
        // No legitimate address here needs one (that's only link-local/scoped, already rejected
        // by IsPublicIpAddress), so reject it outright and use only the parsed form from here on.
        if (ip.Contains('%'))
        {
            ServiceLogger.Warn("[SECURITY] Rejected IP containing a zone ID.");
            return "ERROR: Invalid IP address";
        }
        if (!System.Net.IPAddress.TryParse(ip, out var parsedIp))
            return "ERROR: Invalid IP address";
        // An IPv4-mapped IPv6 address (::ffff:a.b.c.d) is an IPv4 client; grant it as IPv4, or the
        // rule would go to the IPv6 table and never match its traffic. MFAWeb already converts it.
        if (parsedIp.IsIPv4MappedToIPv6) parsedIp = parsedIp.MapToIPv4();
        ip = parsedIp.ToString();
        // Defense in depth: re-enforce the "external addresses only" policy on the
        // privileged side, so a compromised/bypassed MFAWeb cannot make SYSTEM open
        // a firewall rule for a private/loopback source. MFAWeb checks this too.
        if (!IsPublicIpAddress(ip))
        {
            ServiceLogger.Warn($"[SECURITY] Refused firewall rule for non-public IP: {ip}");
            return "ERROR: Only public IP addresses may be authorized";
        }
        // Plain addresses only, the same form MFAAdmin 'add' enforces. MailAddress alone also
        // accepts quoted local parts ("any text"@domain), which can carry spaces, quotes and text
        // such as "Exp: 2000-01-01 00:00" into the Windows rule description the sweeper parses.
        // An account imported from an older database with such a name fails closed here.
        if (!PlainEmailPattern.IsMatch(username) || !MailAddress.TryCreate(username, out _))
            return "ERROR: Invalid username";

        // Bound the configured window in BOTH directions. Without an upper cap a slipped digit
        // (12 -> 120, or 1200) silently produces rules that outlive any plausible session and
        // that the sweeper will not remove for weeks -- quietly turning time-limited access into
        // a standing grant, which defeats the point of the tool. Clamp and say so loudly.
        if (expirationHours < 1)
        {
            ServiceLogger.Warn($"[CONFIG] BouncerConfig:ExpirationHours={expirationHours} is below the " +
                               "minimum of 1; using 1.");
            expirationHours = 1;
        }
        else if (expirationHours > MaxExpirationHours)
        {
            ServiceLogger.Warn($"[CONFIG] BouncerConfig:ExpirationHours={expirationHours} exceeds the " +
                               $"{MaxExpirationHours}-hour maximum; clamping to {MaxExpirationHours}. " +
                               "Check the configuration for a typo.");
            expirationHours = MaxExpirationHours;
        }

        // Same clamp-and-say-so treatment as ExpirationHours above. Only meaningful for IPv6
        // grants, on either platform (see OpenFirewallPort); read once per request rather than per port.
        int ipv6PrefixLength = _config.GetValue<int>("BouncerConfig:Ipv6GrantPrefixLength", MaxIpv6GrantPrefixLength);
        if (ipv6PrefixLength < MinIpv6GrantPrefixLength)
        {
            ServiceLogger.Warn($"[CONFIG] BouncerConfig:Ipv6GrantPrefixLength={ipv6PrefixLength} is below the " +
                               $"minimum of {MinIpv6GrantPrefixLength}; using {MinIpv6GrantPrefixLength}.");
            ipv6PrefixLength = MinIpv6GrantPrefixLength;
        }
        else if (ipv6PrefixLength > MaxIpv6GrantPrefixLength)
        {
            ServiceLogger.Warn($"[CONFIG] BouncerConfig:Ipv6GrantPrefixLength={ipv6PrefixLength} exceeds the " +
                               $"{MaxIpv6GrantPrefixLength}-bit maximum; clamping to {MaxIpv6GrantPrefixLength}. " +
                               "Check the configuration for a typo.");
            ipv6PrefixLength = MaxIpv6GrantPrefixLength;
        }

        // The Linux rule comment carries the username, and iptables stores at most 255 bytes of
        // it. Check the longest comment any configured port could produce (5-digit port, 3-letter
        // protocol, 11-digit expiry) before writing anything, so a long username is refused
        // outright rather than after some of its ports are already open.
        if (!_commands.IsWindows &&
            LinuxIptables.Comment($"{_rulePrefix}{ip}_65535_TCP", username, 99_999_999_999).Length > LinuxIptables.MaxCommentLength)
        {
            ServiceLogger.Warn($"[FIREWALL] Refused: username too long for an iptables rule comment ({username.Length} characters).");
            return $"ERROR: Username is too long for an iptables rule comment ({LinuxIptables.MaxCommentLength} characters at most).";
        }

        var ports = new List<(int Port, string Protocol)>();
        var opened = new List<string>();
        bool applying = false;
        string source = GrantSource(ip, ipv6PrefixLength);
        // One expiry for every rule of this request, and for its [GRANT] line and email, so all
        // of them name the same time. Whole minutes: the Windows rule description holds no seconds.
        var now = DateTime.UtcNow;
        var expiresUtc = new DateTime(now.Ticks - now.Ticks % TimeSpan.TicksPerMinute, DateTimeKind.Utc).AddHours(expirationHours);
        try
        {
            // Serialize grants and expiry so the sweeper cannot delete a concurrently renewed rule.
            lock (_firewallLock)
            {
                // 3. VALIDATE EVERY CONFIGURED PORT, THEN APPLY THEM
                // All entries are checked before any rule is written, so a bad later entry cannot
                // leave the earlier ports open behind an ERROR reply.
                foreach (var portProto in allowedPorts)
                {
                    var ppParts = portProto.Split('/');
                    if (ppParts.Length != 2)
                    {
                        throw new InvalidOperationException($"Configured port '{portProto}' is invalid.");
                    }

                    // Range-check the port. int.TryParse alone accepts 0, negatives and 99999, which
                    // then get handed to iptables/netsh to reject in a much less obvious way.
                    if (!int.TryParse(ppParts[0].Trim(), out int port) || port < 1 || port > 65535)
                    {
                        throw new InvalidOperationException($"Configured port in '{portProto}' is not in 1-65535.");
                    }

                    // Allow-list the protocol. It is interpolated into the iptables/PowerShell command,
                    // and although only root can write this config, an unvalidated value here is an
                    // avoidable way for a typo to become a malformed privileged command.
                    string protocol = ppParts[1].Trim().ToUpperInvariant();
                    if (protocol != "TCP" && protocol != "UDP")
                    {
                        throw new InvalidOperationException($"Protocol in '{portProto}' must be TCP or UDP.");
                    }

                    ports.Add((port, protocol));
                }

                applying = true;
                foreach (var (port, protocol) in ports)
                {
                    OpenFirewallPort(ip, port, username, protocol, expiresUtc, ipv6PrefixLength);
                    opened.Add($"{port}/{protocol}");
                }
            }
        }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[FIREWALL ERROR] {ex.Message} (after {sw.ElapsedMilliseconds}ms)");
            // Ports opened before the failure stay open until they expire; signing in again
            // re-applies all of them. Say which, so a reader of [GRANT] lines is not left blind.
            // Written for any failure while rules were being written, even with none confirmed:
            // the failed port's rule may have been written before its check failed.
            if (applying)
                ServiceLogger.Warn(GrantLogLine(username, ip, source, opened, expiresUtc, partial: true) +
                                   $" failed={ports[opened.Count].Port}/{ports[opened.Count].Protocol}");
            return $"ERROR: {ex.Message}";
        }

        // Only after every port opened: the line and the notice report a grant, not an attempt.
        // Nothing here may change the reply: the rules are already in place.
        try
        {
            ServiceLogger.Log($"[IPC] Request completed in {sw.ElapsedMilliseconds}ms");
            ServiceLogger.Log(GrantLogLine(username, ip, source, opened, expiresUtc));
            // Sent in the background, so a slow relay does not delay the reply to MFAWeb.
            if (_loginNotice)
                ServiceMail.QueueLoginNotice(_config, username, ip, source, opened, expiresUtc, now);
        }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[GRANT] Could not record the grant: {ex.Message}");
        }
        return "SUCCESS";
    }

    // Returns false for private, loopback, link-local, CGNAT, and unspecified
    // ranges — mirrors MFAWeb's IsPublicIpAddress so the privileged side enforces
    // the same "external addresses only" policy independently.
    private static bool IsPublicIpAddress(string ipString)
    {
        if (!System.Net.IPAddress.TryParse(ipString, out var ip))
            return false;

        // Normalize IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1) so it's judged by its IPv4 value.
        if (ip.IsIPv4MappedToIPv6) ip = ip.MapToIPv4();

        if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetwork)
        {
            byte[] b = ip.GetAddressBytes();
            if (b[0] == 10) return false;                                   // 10.0.0.0/8
            if (b[0] == 172 && b[1] >= 16 && b[1] <= 31) return false;      // 172.16.0.0/12
            if (b[0] == 192 && b[1] == 168) return false;                   // 192.168.0.0/16
            if (b[0] == 127) return false;                                  // 127.0.0.0/8 loopback
            if (b[0] == 169 && b[1] == 254) return false;                   // 169.254.0.0/16 link-local
            if (b[0] == 100 && b[1] >= 64 && b[1] <= 127) return false;     // 100.64.0.0/10 CGNAT
            if (b[0] == 0) return false;                                    // 0.0.0.0/8
        }
        else if (ip.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6)
        {
            if (ip.IsIPv6SiteLocal || ip.IsIPv6LinkLocal || System.Net.IPAddress.IsLoopback(ip)
                || ip.Equals(System.Net.IPAddress.IPv6Any))                 // :: (unspecified)
                return false;
            byte[] b = ip.GetAddressBytes();
            if ((b[0] & 0xFE) == 0xFC) return false;                        // fc00::/7 ULA
        }
        return true;
    }

    // IPC requests may carry secrets in DB: commands (provisioning tokens, credential
    // material). Log only the command name, never the arguments. Firewall requests
    // ("IP|Username") are not secret and pass through.
    private static string RedactRequest(string request)
    {
        if (request.StartsWith("DB:", StringComparison.OrdinalIgnoreCase))
        {
            string body = request.Substring(3);
            int bar = body.IndexOf('|');
            string cmd = bar < 0 ? body : body.Substring(0, bar);
            return $"DB:{NeutralizeTags(cmd)}|<redacted>";
        }
        return NeutralizeTags(request);
    }

    // The request is logged before it is validated, so it must not be able to look like a log
    // tag such as [GRANT] to something reading the log (0.7.0 audit). Same swap as ProbeLog's.
    private static string NeutralizeTags(string text) => text.Replace('[', '(').Replace(']', ')');

    // -----------------------------------------------------------------------
    // FIREWALL OPERATIONS
    // -----------------------------------------------------------------------
    // One line per successful grant, for anything that reads the log (a "new location" monitor,
    // a SIEM): who, from where, what the rule allows, and until when, in key=value form. Its
    // format is meant to stay stable; add fields at the end rather than change these. Every
    // value is validated before this point (plain email, parsed address, ports from config),
    // so none contains a space or '='.
    internal static string GrantLogLine(string username, string ip, string source, IEnumerable<string> ports, DateTime expiresUtc,
        bool partial = false)
        => $"[{(partial ? "GRANT-PARTIAL" : "GRANT")}] user={username} ip={ip} source={source} ports={string.Join(",", ports)} " +
           $"expires={expiresUtc.ToString("yyyy-MM-ddTHH:mm:ssZ", System.Globalization.CultureInfo.InvariantCulture)}";

    // The source a grant matches: the address itself, or for IPv6 with a prefix below 128 its
    // containing network. Shared by the rule and the sign-in notice, so the email names what
    // the firewall actually allows.
    internal static string GrantSource(string ip, int ipv6PrefixLength)
    {
        var address = System.Net.IPAddress.Parse(ip);
        if (address.AddressFamily != AddressFamily.InterNetworkV6 || ipv6PrefixLength >= 128)
            return ip;
        // Host bits are cleared here rather than left to IPNetwork: its constructor is
        // documented to reject a base address with host bits set, even though current
        // runtimes clear them instead. Neither behavior is relied on this way.
        byte[] bytes = address.GetAddressBytes();
        for (int bit = ipv6PrefixLength; bit < 128; bit++)
            bytes[bit / 8] &= (byte)~(0x80 >> (bit % 8));
        return $"{new System.Net.IPAddress(bytes)}/{ipv6PrefixLength}";
    }

    private void OpenFirewallPort(string ip, int port, string username, string protocol, DateTime expiresUtc, int ipv6PrefixLength)
    {
        // Invariant culture: ':' in a .NET format string is the culture's time separator, which is '.'
        // in some locales -- and the sweeper parses this text to decide when the rule expires.
        string expiresClean = expiresUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        string ruleName     = $"{_rulePrefix}{ip}_{port}_{protocol}";
        var fw = System.Diagnostics.Stopwatch.StartNew();
        ServiceLogger.Log($"[FIREWALL] Configuring rule: {ruleName}...");

        // For IPv6 grants narrower than /128, match the containing network rather than the exact
        // host address -- see the Ipv6GrantPrefixLength constants' comment for why. Applies on
        // both platforms: Windows' -RemoteAddress accepts CIDR notation the same way iptables/
        // ip6tables do. ip is already validated upstream (IsPublicIpAddress), so Parse here
        // reflects an address family already accepted, never unvalidated user input. IPv4 is
        // never widened: the source spec is always the bare address there.
        string sourceSpec = GrantSource(ip, ipv6PrefixLength);

        if (_commands.IsWindows)
        {
            // Escape single quotes for PowerShell string safety ('' is the PS escape for ')
            string safeUsername = username.Replace("'", "''");
            string description  = $"User: {safeUsername} Exp: {expiresClean}";

            string script = $@"
                $n     = '{ruleName}';
                $desc  = '{description}';
                $ip    = '{sourceSpec}';
                $p     = {port};
                $proto = '{protocol}';

                if (Get-NetFirewallRule -Name $n -ErrorAction SilentlyContinue) {{
                    Set-NetFirewallRule -Name $n `
                        -Description $desc `
                        -RemoteAddress $ip `
                        -LocalPort $p `
                        -Protocol $proto `
                        -Direction Inbound `
                        -Action Allow `
                        -Enabled True `
                        -Profile Any `
                        -ErrorAction Stop
                }} else {{
                    New-NetFirewallRule -Name $n -DisplayName $n `
                        -Group 'MFA Firewall' `
                        -Description $desc `
                        -Direction Inbound `
                        -LocalPort $p `
                        -Protocol $proto `
                        -Action Allow `
                        -RemoteAddress $ip `
                        -Enabled True `
                        -Profile Any `
                        -ErrorAction Stop
                }}
            ";

            _commands.PowerShell(script);
            ServiceLogger.Debug($"[FIREWALL] Rule script completed in {fw.ElapsedMilliseconds}ms. Verifying...");

            string verifyOutput = _commands.PowerShell(
                $"Get-NetFirewallRule -ErrorAction Stop | Where-Object {{ $_.Name -eq '{ruleName}' }} | Select-Object -ExpandProperty Name"
            ).Trim();
            ServiceLogger.Debug($"[FIREWALL] Verify completed in {fw.ElapsedMilliseconds}ms total.");

            if (verifyOutput.Equals(ruleName, StringComparison.OrdinalIgnoreCase))
                ServiceLogger.Log($"[SUCCESS] Rule verified: {protocol}/{port} OPEN for {sourceSpec}.");
            else
                throw new InvalidOperationException($"Rule '{ruleName}' could not be verified after creation.");
        }
        else
        {
            // Linux: iptables (IPv4) / ip6tables (IPv6) implementation. Which table depends on
            // the grant's own address family -- ip is already validated/parsed upstream, so this
            // reflects the family IsPublicIpAddress already accepted, not user-controlled text.
            // If your distro uses nftables, ufw, or firewalld instead, replace the
            // iptables/ip6tables calls below with the equivalent commands for your backend.
            // The rule name and expiry format used in the comment must stay consistent
            // with SweepExpiredRules so the sweeper can find and remove them.
            string table    = LinuxTable(ip);
            string proto    = protocol.ToLowerInvariant();
            long   expEpoch = new DateTimeOffset(expiresUtc).ToUnixTimeSeconds();
            // The username goes into the comment so that 'MFAAdmin delete' can find and remove
            // this user's grants, as it does on Windows. It is a plain email (checked in
            // ProcessFirewallRequest), so it contains no quote, space or shell character.
            string comment  = LinuxIptables.Comment(ruleName, username, expEpoch);
            if (comment.Length > LinuxIptables.MaxCommentLength)
                throw new InvalidOperationException(
                    $"Username is too long for an iptables rule comment ({LinuxIptables.MaxCommentLength} characters at most).");

            // Upsert: remove any existing rule for this IP+port, then insert a fresh one.
            // iptables -I is not idempotent on its own — without the delete step it would
            // stack duplicate rules on repeated logins from the same IP. A prior rule for this
            // exact ruleName is necessarily in the same table, since the name embeds this IP.
            // The rule name carries no username, so a sign-in by a different user from the same
            // address replaces the rule and its user tag, as Set-NetFirewallRule does on Windows.
            // (A different host address in the same widened /64 gets its own ruleName and its
            // own overlapping rule rather than being deduplicated against this one -- simpler and
            // still correct, since the sweeper expires each independently regardless of overlap.)
            // The whole table is read, so a rule for this name in another chain (written before
            // IptablesChain changed) is replaced too. The same listing is used to refuse a chain
            // that has gone missing or become reachable from FORWARD or OUTPUT since startup.
            string existing = _commands.Iptables(table, LinuxIptables.ListAllArguments);
            string? chainProblem = LinuxIptables.ChainProblem(existing, _chain);
            if (chainProblem != null)
                throw new InvalidOperationException($"{table}: {chainProblem} (BouncerConfig:IptablesChain).");
            foreach (string line in existing.Split('\n', StringSplitOptions.RemoveEmptyEntries))
            {
                if (TryGetManagedRule(line, out var name, out _) && name == ruleName)
                    DeleteLinuxRule(table, line);
            }

            _commands.Iptables(table, "-I", _chain, "-p", proto, "--dport", port.ToString(System.Globalization.CultureInfo.InvariantCulture),
                               "-s", sourceSpec, "-j", "ACCEPT", "-m", "comment", "--comment", comment);
            ServiceLogger.Debug($"[FIREWALL] {table} rule inserted in {fw.ElapsedMilliseconds}ms. Verifying...");

            // Verify by scanning the rule list for our comment, not with `iptables -C`.
            // -C requires the specification to match exactly, including every match module, and
            // the rule we just inserted carries "-m comment --comment ...". A -C without that
            // comment therefore never matches a rule that exists, which reported every
            // successful Linux grant as [FAILED] while the rule was in fact present and working.
            // Scanning also matches how the upsert above and SweepExpiredRules locate rules.
            string after = _commands.Iptables(table, LinuxIptables.ListAllArguments);
            bool verified = after
                .Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Any(l => l.StartsWith($"-A {_chain} ", StringComparison.Ordinal)
                          && TryGetManagedRule(l, out var name, out var expiry) && name == ruleName && expiry == expEpoch);

            if (verified)
                ServiceLogger.Log($"[SUCCESS] {table} rule verified: {protocol}/{port} OPEN for {sourceSpec}.");
            else
                throw new InvalidOperationException($"{table} rule could not be verified: {protocol}/{port} for {sourceSpec}.");
        }
    }

    // ip is already validated/parsed by the caller (IsPublicIpAddress), so Parse here reflects an
    // address family already accepted, never unvalidated user input.
    private static string LinuxTable(string ip)
        => System.Net.IPAddress.Parse(ip).AddressFamily == AddressFamily.InterNetworkV6 ? "ip6tables" : "iptables";

    internal static string RunPowerShell(string script)
    {
        string full   = $"$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'; Import-Module NetSecurity -ErrorAction Stop; {script}";
        string base64 = Convert.ToBase64String(Encoding.Unicode.GetBytes(full));

        var psi = new ProcessStartInfo(WindowsPowerShell.ExePath,
            $"-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand {base64}")
        {
            CreateNoWindow       = true,
            UseShellExecute      = false,
            RedirectStandardOutput = true,
            RedirectStandardError  = true
        };

        var result = FirewallCommandRunner.Run(psi);
        if (!string.IsNullOrWhiteSpace(result.StandardError))
            ServiceLogger.Warn($"[PS STDERR] {result.StandardError}");
        return result.StandardOutput;
    }

    // Runs iptables/ip6tables directly -- no shell is involved, so no argument is ever parsed as
    // shell syntax -- and waits for the xtables lock if another program holds it.
    internal static string RunIptables(string table, string[] args)
    {
        var result = FirewallCommandRunner.Run(LinuxIptables.StartInfo(table, args));
        if (!string.IsNullOrWhiteSpace(result.StandardError))
            ServiceLogger.Warn($"[{table.ToUpperInvariant()} STDERR] {result.StandardError}");
        return result.StandardOutput;
    }

    // -----------------------------------------------------------------------
    // FIREWALL SWEEPER: Remove expired rules every 5 minutes
    // -----------------------------------------------------------------------
    internal async Task RunSweeperAsync(CancellationToken stoppingToken)
    {
        // Prefer to start only once this process owns the IPC endpoint, so a duplicate stays
        // inert -- but never let that wait stop rules from expiring. See IpcOwnership.MaxWait.
        try
        {
            await IpcOwnership.Claimed.WaitAsync(IpcOwnership.MaxWait, stoppingToken);
        }
        catch (TimeoutException)
        {
            ServiceLogger.Warn(
                $"[SWEEPER] IPC endpoint not owned after {IpcOwnership.MaxWait.TotalMinutes:0} minutes - " +
                "sweeping anyway so open rules still expire. Expect an IPC alert explaining why the " +
                "endpoint is unavailable.");
        }

        ServiceLogger.Log("[SWEEPER] Starting...");
        SweepAndReport();
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));

        while (await timer.WaitForNextTickAsync(stoppingToken))
            SweepAndReport();
    }

    // A failed pass is logged every time. Two in a row (ten minutes) also send an email, at most
    // once a day: a rule that cannot be removed stays open past its expiry, which is exactly the
    // standing access this service exists to prevent, so it must not be visible only in a log.
    // A single failure is not emailed, since a briefly held firewall lock can cause one.
    private int _consecutiveSweepFailures;
    private DateTime _lastSweepAlertUtc = DateTime.MinValue;

    private DateTime _lastLogFileAlertUtc = DateTime.MinValue;

    private void SweepAndReport()
    {
        string? logNote = ServiceLogger.TakeLogFileNote();
        if (logNote != null && DateTime.UtcNow - _lastLogFileAlertUtc > TimeSpan.FromHours(24))
        {
            bool sent = SendAlert("LOGFILE", $"[MFA] Problem with MFAService's log file on {Environment.MachineName}",
                "MFAService found something wrong with its log file or directory:\n\n" + logNote +
                "\n\nA file it did not create, at a log file's name, was most likely put there by the web " +
                "account (MFAWeb), which can create files in the log directory. Check MFAWeb. A directory " +
                "that is not sticky should be mode 3770 (INSTALL.md); running MFAAdmin as root restores it. " +
                "This email is sent at most once a day; every occurrence is in the log.");
            if (sent) _lastLogFileAlertUtc = DateTime.UtcNow;
        }

        try
        {
            SweepExpiredRules();
            _consecutiveSweepFailures = 0;
        }
        catch (Exception ex)
        {
            _consecutiveSweepFailures++;
            ServiceLogger.Error($"[SWEEPER ERROR] {ex.Message}");
            if (_consecutiveSweepFailures >= 2 && DateTime.UtcNow - _lastSweepAlertUtc > TimeSpan.FromHours(24))
            {
                // The daily throttle starts only once an email actually went out, so a mail
                // failure does not silence the alert for a day.
                bool sent = SendAlert("SWEEPER", $"[MFA] Firewall rules are not being expired on {Environment.MachineName}",
                    $"The firewall sweeper has failed {_consecutiveSweepFailures} passes in a row. Rules it " +
                    "cannot remove stay open past their expiry.\n\nLatest error:\n" + ex.Message +
                    "\n\nCheck 'MFAAdmin diag' and remove any expired rule by hand. Further failures are " +
                    "logged on every pass; this email is sent at most once a day.");
                if (sent) _lastSweepAlertUtc = DateTime.UtcNow;
            }
        }
    }

    internal void SweepExpiredRules()
    {
        lock (_firewallLock)
            SweepExpiredRulesLocked();
    }

    private void SweepExpiredRulesLocked()
    {
        ServiceLogger.Log("[SWEEPER] Checking for expired rules...");

        // Each rule is handled on its own: a rule that cannot be deleted, or one that carries the
        // prefix but no readable expiry, is recorded and the pass carries on with the rest.
        // Stopping at the first failure left every later rule open, pass after pass. Failures are
        // reported together at the end (RunSweeperAsync logs them and alerts by email).
        var problems = new List<string>();
        int removed = 0;

        if (_commands.IsWindows)
        {
            // The expiry in the rule description is written with the invariant culture (see
            // OpenFirewallPort). Older versions used the system culture, whose time separator is
            // '.' in some locales (fi-FI, da-DK, id-ID), so accept either and normalize; such a
            // rule used to match nothing and was never removed.
            //
            // An expiry further ahead than MaxExpirationHours (plus an hour of slack) cannot have
            // been written by this version, so it is removed too: a rule from an older version on
            // a non-Gregorian system calendar (th-TH wrote the year as 2569), or an altered
            // description, would otherwise stay open indefinitely.
            //
            // Rules are removed first and then checked with one listing, made with errors stopping
            // the script, so a failed lookup is a failure rather than taken to mean the rules are
            // gone. (Listing after every removal made a large batch overrun the command timeout.)
            string reaperScript = $@"
                $rules = Get-NetFirewallRule -ErrorAction Stop | Where-Object {{ $_.DisplayName -like '{_rulePrefix}*' }}
                $nowUtc = (Get-Date).ToUniversalTime()
                $nowUtcString = $nowUtc.ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
                $maxUtcString = $nowUtc.AddHours({MaxExpirationHours + 1}).ToString('yyyy-MM-dd HH:mm', [cultureinfo]::InvariantCulture)
                $removed = @()

                foreach ($rule in $rules) {{
                    if ($rule.Description -match 'Exp:\s*(\d{{4}}-\d{{2}}-\d{{2}}\s\d{{2}})[:.](\d{{2}})') {{
                        $expString = $matches[1] + ':' + $matches[2]
                        $beyondMax = $expString -gt $maxUtcString
                        if ($nowUtcString -ge $expString -or $beyondMax) {{
                            try {{
                                Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop
                                $removed += ,@($rule, $beyondMax, $expString)
                            }} catch {{
                                Write-Output ('FAILED|' + $rule.DisplayName + '|' + $_.Exception.Message)
                            }}
                        }}
                    }} else {{
                        Write-Output ('UNPARSEABLE|' + $rule.DisplayName)
                    }}
                }}

                if ($removed.Count -gt 0) {{
                    $still = @(Get-NetFirewallRule -ErrorAction Stop | ForEach-Object {{ $_.Name }})
                    foreach ($entry in $removed) {{
                        $rule = $entry[0]
                        if ($still -contains $rule.Name) {{
                            Write-Output ('FAILED|' + $rule.DisplayName + '|the rule remains after deletion')
                        }} elseif ($entry[1]) {{
                            Write-Output ('BEYONDMAX|' + $rule.DisplayName + '|' + $entry[2])
                        }} else {{
                            Write-Output ('REMOVED|' + $rule.DisplayName)
                        }}
                    }}
                }}
            ";

            string results = _commands.PowerShell(reaperScript).Trim();
            foreach (string line in results.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
            {
                string[] parts = line.Split('|', 3);
                switch (parts[0])
                {
                    case "REMOVED" when parts.Length >= 2:
                        ServiceLogger.Log($"[SWEEPER] Expired rule removed: {parts[1]}");
                        removed++;
                        break;
                    case "BEYONDMAX" when parts.Length >= 2:
                        ServiceLogger.Warn($"[SWEEPER] Removed rule {parts[1]}: its expiry ({(parts.Length > 2 ? parts[2] : "?")}) is " +
                                           $"more than {MaxExpirationHours} hours ahead, which this version never writes.");
                        removed++;
                        break;
                    case "FAILED" when parts.Length >= 2:
                        problems.Add($"could not remove expired rule {parts[1]}: {(parts.Length > 2 ? parts[2] : "unknown error")}");
                        break;
                    case "UNPARSEABLE" when parts.Length >= 2:
                        problems.Add($"rule {parts[1]} has the prefix but no readable expiry, so it is never removed");
                        break;
                    default:
                        problems.Add($"unexpected sweeper output: {line}");
                        break;
                }
            }
        }
        else
        {
            // Linux: parse 'iptables -S' (IPv4) and 'ip6tables -S' (IPv6), every chain, and delete
            // any of our rules whose stored expiry epoch has passed, from the chain it is in.
            // Grants can land in either table depending on the client's address family, so both
            // must be swept every pass, and a failure in one must not skip the other. Update these
            // commands if your distro uses nftables, ufw, or firewalld instead.
            long nowEpoch = DateTimeOffset.UtcNow.ToUnixTimeSeconds();
            // iptables quotes a comment only when it has a space, so match both forms.
            string prefixComment = $"--comment \"{_rulePrefix}", prefixCommentBare = $"--comment {_rulePrefix}";

            foreach (string table in LinuxIptables.Tables)
            {
                string rules;
                try { rules = _commands.Iptables(table, LinuxIptables.ListAllArguments); }
                catch (Exception ex) { problems.Add($"could not list {table} rules: {ex.Message}"); continue; }

                foreach (string line in rules.Split('\n', StringSplitOptions.RemoveEmptyEntries))
                {
                    if (!TryGetManagedRule(line, out var name, out var expiry))
                    {
                        if (line.TrimStart().StartsWith("-A ", StringComparison.Ordinal) && (line.Contains(prefixComment, StringComparison.Ordinal) || line.Contains(prefixCommentBare, StringComparison.Ordinal)))
                            problems.Add($"{table} rule has the prefix but no readable expiry, so it is never removed: {line.Trim()}");
                        continue;
                    }
                    // An expiry further ahead than MaxExpirationHours (plus an hour of slack) was
                    // not written by this version -- an altered comment -- so remove it too.
                    bool beyondMax = expiry > nowEpoch + (MaxExpirationHours + 1) * 3600L;
                    if (nowEpoch < expiry && !beyondMax) continue;
                    try
                    {
                        DeleteLinuxRule(table, line);
                        if (beyondMax)
                            ServiceLogger.Warn($"[SWEEPER] Removed {table} rule {name}: its expiry is more than " +
                                               $"{MaxExpirationHours} hours ahead, which this version never writes.");
                        else
                            ServiceLogger.Log($"[SWEEPER] Expired {table} rule removed: {name}");
                        removed++;
                    }
                    catch (Exception ex)
                    {
                        problems.Add($"could not remove expired {table} rule {name}: {ex.Message}");
                    }
                }
            }
        }

        if (problems.Count > 0)
            throw new InvalidOperationException(
                $"{problems.Count} problem(s); removed {removed} rule(s). " + string.Join("; ", problems));

        ServiceLogger.Log(removed > 0
            ? $"[SWEEPER] Done. Removed {removed} rule(s)."
            : "[SWEEPER] No expired rules found.");
    }

    // iptables -S quotes comments containing spaces. Match the complete generated comment,
    // including its delimiter: port 22 must never match 2222, nor TCP match UDP. The old
    // protocol-less names, and comments without a user tag, are still understood by expiry,
    // so upgrades do not strand grants.
    private bool TryGetManagedRule(string line, out string name, out long expiry)
        => LinuxIptables.TryParseManagedRule(line, _rulePrefix, out name, out expiry, out _);

    private void DeleteLinuxRule(string table, string line)
    {
        string rule = line.Trim();
        _commands.Iptables(table, LinuxIptables.DeleteArguments(rule));
        string remaining = _commands.Iptables(table, LinuxIptables.ListAllArguments);
        if (remaining.Split('\n', StringSplitOptions.RemoveEmptyEntries).Any(l => l.Trim() == rule))
            throw new InvalidOperationException($"{table} rule remains after deletion.");
    }
}

// -----------------------------------------------------------------------
// DATABASE LOCK SERVICE
// Hardens users.dat with ReadOnly at startup (defense-in-depth on top of
// NTFS ACLs). SaveUsers() clears and immediately restores ReadOnly around
// every write, so no periodic sweep is needed.
// -----------------------------------------------------------------------
// Mail from MFAService: alerts to Smtp:NotifyAddress, and the passkey-registration notice.
// System.Net.Mail (BCL), so MFAService takes no mail-library dependency. SmtpTransportPolicy is
// checked on every send.
internal static class ServiceMail
{
    internal static bool SendToAdmin(IConfiguration config, string tag, string subject, string body)
    {
        var notify = config["Smtp:NotifyAddress"];
        if (string.IsNullOrWhiteSpace(notify))
        {
            ServiceLogger.Warn($"[{tag}] Smtp:NotifyAddress is not configured - cannot send alert.");
            return false;
        }
        // Named in every admin message, since one NotifyAddress often serves several servers.
        return Send(config, tag, notify, subject, body + $"\nServer: {Environment.MachineName}");
    }

    internal static bool Send(IConfiguration config, string tag, string to, string subject, string body)
    {
        var host = config["Smtp:Host"];
        var from = config["Smtp:FromAddress"];
        if (string.IsNullOrWhiteSpace(host) || string.IsNullOrWhiteSpace(from))
        {
            ServiceLogger.Warn($"[{tag}] Smtp Host/FromAddress not fully configured - cannot send email.");
            return false;
        }

        var user = config["Smtp:Username"];
        var pass = config["Smtp:Password"];
        try
        {
            int port = SmtpTransportPolicy.GetPort(config);
            bool useSsl = SmtpTransportPolicy.GetUseSsl(config, host);
            using var msg = new MailMessage(from, to) { Subject = subject, Body = body };
            // SmtpClient.Send is synchronous and defaults to a 100s timeout. Alerts are sent from
            // the startup path and from check cycles, where an unreachable relay is common.
            using var client = new SmtpClient(host, port) { EnableSsl = useSsl, Timeout = 10000 };
            if (!string.IsNullOrWhiteSpace(user) && !string.IsNullOrWhiteSpace(pass))
                client.Credentials = new System.Net.NetworkCredential(user, pass);
            client.Send(msg);
            ServiceLogger.Log($"[{tag}] Email sent to {to}: {subject}");
            return true;
        }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[{tag}] Failed to send email to {to}: {ex.Message}");
            return false;
        }
    }

    // Sent when a passkey is registered: to the account's own address and to
    // Smtp:NotifyAddress. A registration the user did not make (a leaked provisioning email, or
    // MFAWeb misused) is otherwise visible only in the logs. Sent in the background, so a slow
    // relay does not delay the registration reply.
    internal static (string Subject, string UserBody, string AdminBody) PasskeyNotice(string siteName, string username, DateTime whenUtc)
    {
        string when = whenUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", System.Globalization.CultureInfo.InvariantCulture);
        return ($"[{siteName}] Passkey registered for {username}",
                $"A passkey was registered for {username} at {when}. It can now be used to sign in to {siteName}.\n\n" +
                "If you did not register it, contact your administrator now.",
                $"A passkey was registered for {username} at {when}.\n\n-- MFAService");
    }

    // LoginNotice:SendEmail: one email to Smtp:NotifyAddress per successful grant, naming the
    // account, the client address, the network the rule allows, the ports and the expiry.
    // Every value is validated before it gets here (plain email, parsed address, ports from
    // config), so none can carry a line break into the subject.
    internal static (string Subject, string Body) LoginNotice(string siteName, string server, string username, string ip,
        string source, IEnumerable<string> ports, DateTime expiresUtc, DateTime whenUtc)
    {
        var inv = System.Globalization.CultureInfo.InvariantCulture;
        string when = whenUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", inv);
        string until = expiresUtc.ToString("yyyy-MM-dd HH:mm 'UTC'", inv);
        string allowed = source == ip ? ip : $"{source} (the network containing {ip})";
        return ($"[{siteName}] {username} signed in from {ip} on {server}",
                $"{username} signed in from {ip} at {when}.\n" +
                $"Opened on {server}: {string.Join(", ", ports)}, for {allowed}, until {until}.\n\n-- MFAService");
    }

    // A grant needs a passkey sign-in, so in normal use this is a handful of emails a day. The
    // cap is for the case where something else reaches the IPC endpoint and requests grants in
    // a loop: the log still records every grant, only the email volume is bounded.
    internal const int MaxLoginNoticesPerHour = 60;
    private static readonly object _loginNoticeLock = new();
    private static DateTime _loginNoticeWindowStart = DateTime.MinValue;
    private static int _loginNoticeCount;

    internal static bool TakeLoginNoticeSlot(DateTime nowUtc)
    {
        lock (_loginNoticeLock)
        {
            // A clock stepped backward also starts a new window, or notices would stay
            // suppressed until the clock caught up with the old window.
            if (nowUtc < _loginNoticeWindowStart || nowUtc - _loginNoticeWindowStart >= TimeSpan.FromHours(1))
            {
                _loginNoticeWindowStart = nowUtc;
                _loginNoticeCount = 0;
            }
            _loginNoticeCount++;
            if (_loginNoticeCount == MaxLoginNoticesPerHour + 1)
                ServiceLogger.Warn($"[LOGIN] More than {MaxLoginNoticesPerHour} sign-in notices this hour; " +
                                   "no more are emailed until the hour is up. Every grant is still logged.");
            return _loginNoticeCount <= MaxLoginNoticesPerHour;
        }
    }

    internal static void QueueLoginNotice(IConfiguration config, string username, string ip, string source,
        IEnumerable<string> ports, DateTime expiresUtc, DateTime whenUtc)
    {
        if (!TakeLoginNoticeSlot(whenUtc)) return;
        var (subject, body) = LoginNotice(config["SiteName"] ?? "MFA Auth", Environment.MachineName,
            username, ip, source, ports.ToList(), expiresUtc, whenUtc);
        _ = Task.Run(() => SendToAdmin(config, "LOGIN", subject, body));
    }

    internal static void QueuePasskeyNotice(IConfiguration? config, string username, DateTime whenUtc)
    {
        if (config == null) return;
        var (subject, userBody, adminBody) = PasskeyNotice(config["SiteName"] ?? "MFA Auth", username, whenUtc);
        _ = Task.Run(() =>
        {
            Send(config, "PASSKEY", username, subject, userBody);
            if (!string.IsNullOrWhiteSpace(config["Smtp:NotifyAddress"]))
                SendToAdmin(config, "PASSKEY", subject, adminBody);
        });
    }
}

public class DatabaseLockService : BackgroundService
{
    private static readonly string DbPath = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
        ? @"C:\ProgramData\MFAAuth\users.dat"
        : @"/etc/mfa-auth/users.json";

    private static byte[] Entropy = Array.Empty<byte>();

    // Cross-process lock shared by MFAService and MFAAdmin, the only two writers, to serialize
    // their writes: a lock file beside the database on both platforms (Shared/DbFileLock.cs,
    // which also says why it is no longer a named mutex). MFAWeb never writes the store and does
    // not take it.
    // For the passkey-registration notice (ServiceMail.QueuePasskeyNotice); the DB handlers are static.
    private static IConfiguration? _config;

    public DatabaseLockService(IConfiguration config)
    {
        // Required and validated on Windows only; see Shared/DpapiEntropy.cs.
        Entropy = DpapiEntropy.Load(config);
        _config = config;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // A duplicate instance must not touch the user database either. Its writes would race
        // the real service's, and the cross-process database lock is not held across them.
        // See IpcOwnership.
        await IpcOwnership.Claimed.WaitAsync(stoppingToken);

        // Ensure the DB file is ReadOnly at startup. SaveUsers() will clear and
        // restore this attribute around every write, so no periodic sweep is needed.
        if (File.Exists(DbPath))
        {
            var attrs = File.GetAttributes(DbPath);
            if ((attrs & FileAttributes.ReadOnly) == 0)
            {
                File.SetAttributes(DbPath, attrs | FileAttributes.ReadOnly);
                ServiceLogger.Log("[DB] ReadOnly attribute applied to database at startup.");
            }

            // On Linux, enforce mode 640 so only the owning user (root) and the
            // service group (which MFAWeb's account must be a member of) can read
            // the file, and nobody else.  This corrects any permissive umask left
            // by MFAAdmin when it first created the file.
            // Group ownership (chown root:<service-group>) must be set once at
            // deployment time — there is no managed API for chown.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                var desired = UnixFileMode.UserRead | UnixFileMode.UserWrite |
                              UnixFileMode.GroupRead;          // 640
                if (File.GetUnixFileMode(DbPath) != desired)
                {
                    File.SetUnixFileMode(DbPath, desired);
                    ServiceLogger.Log("[DB] Unix file mode set to 640.");
                }
            }
        }

        // Mirrors FirewallWorkerService's rule sweep above: periodic cleanup, not just a
        // reactive check at request time, so an unused enrollment password doesn't linger
        // in the database once its window has passed.
        try { SweepExpiredProvisioning(); }
        catch (Exception ex) { ServiceLogger.Error($"[DB SWEEPER ERROR] {ex.Message}"); }
        using var timer = new PeriodicTimer(TimeSpan.FromMinutes(5));

        while (await timer.WaitForNextTickAsync(stoppingToken))
        {
            try { SweepExpiredProvisioning(); }
            catch (Exception ex) { ServiceLogger.Error($"[DB SWEEPER ERROR] {ex.Message}"); }
        }
    }

    // add/reprovision give the TOTP and passkey links the same expiry (one shared `expiresUtc`
    // local in both), so PasskeyProvisioningExpiresUtc -- always set, unlike the TOTP-only field
    // -- is the right check for "has this account's window closed" regardless of whether TOTP is
    // compiled in. Whichever path wasn't completed gets cleaned up as if it had been (AddPasskey
    // and BurnTotpToken already do this on their own success paths). The password is only
    // cleared when TOTP isn't confirmed: a confirmed account needs it for every future /auth
    // login, and this expiry has nothing to do with that.
    private static void SweepExpiredProvisioning()
    {
        using var lk = AcquireDbLock();
        if (lk == null) { ServiceLogger.Warn("[DB SWEEPER] Timed out waiting for the database lock."); return; }

        var users = LoadUsers();
        var now = DateTime.UtcNow;
        int cleared = users.Count(user => TryCleanExpiredProvisioning(user, now));

        if (cleared > 0)
        {
            SaveUsers(users);
            ServiceLogger.Log($"[DB SWEEPER] Cleared expired provisioning state for {cleared} account(s).");
        }
    }

    // Pure decision logic, deliberately factored out of the file I/O above: given one user's
    // state and the current time, does anything need clearing, and what. No DB/file dependency,
    // so it's directly testable against constructed UserEntry values rather than needing a real
    // users.dat and the full sweep/lock/save path around it. Returns whether it changed anything.
    internal static bool TryCleanExpiredProvisioning(UserEntry user, DateTime now)
    {
        if (user.PasskeyProvisioningExpiresUtc is not { } expiry || now <= expiry) return false;
        bool alreadyClean = user.PasskeyProvisioningToken == null && !user.PasskeyRegistrationReady
            && user.ProvisioningToken == null
            && (user.TotpConfirmed || string.IsNullOrEmpty(user.PasswordHash));
        if (alreadyClean) return false;

        user.PasskeyProvisioningToken      = null;
        user.PasskeyProvisioningExpiresUtc = null;
        user.PasskeyRegistrationReady      = false;
        // BurnTotpToken already nulls these on the confirmed path, so this only ever has
        // something to do on a TOTP link that also expired unused.
        user.ProvisioningToken      = null;
        user.ProvisioningExpiresUtc = null;
        if (!user.TotpConfirmed) user.PasswordHash = "";
        return true;
    }

    // -----------------------------------------------------------------------
    // DATABASE READ / WRITE (MFAService is the sole writer)
    // -----------------------------------------------------------------------
    private static List<UserEntry> LoadUsers()
    {
        if (!File.Exists(DbPath)) return new List<UserEntry>();
        try
        {
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            {
                byte[] encrypted = File.ReadAllBytes(DbPath);
                byte[] raw       = ProtectedData.Unprotect(encrypted, Entropy, DataProtectionScope.LocalMachine);
                return JsonSerializer.Deserialize<List<UserEntry>>(Encoding.UTF8.GetString(raw)) ?? new List<UserEntry>();
            }
            return JsonSerializer.Deserialize<List<UserEntry>>(File.ReadAllText(DbPath)) ?? new List<UserEntry>();
        }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[DB] Failed to load database: {ex.Message}");
            return new List<UserEntry>();
        }
    }

    private static void SaveUsers(List<UserEntry> users)
    {
        // Clear ReadOnly before writing; restore it immediately after.
        // The caller always holds the cross-process lock, so no other writer
        // can race between the attribute clear and the attribute restore.
        if (File.Exists(DbPath))
        {
            var attrs = File.GetAttributes(DbPath);
            if ((attrs & FileAttributes.ReadOnly) != 0)
                File.SetAttributes(DbPath, attrs & ~FileAttributes.ReadOnly);
        }

        string json = JsonSerializer.Serialize(users, new JsonSerializerOptions { WriteIndented = true });
        byte[] payload = RuntimeInformation.IsOSPlatform(OSPlatform.Windows)
            ? ProtectedData.Protect(Encoding.UTF8.GetBytes(json), Entropy, DataProtectionScope.LocalMachine)
            : Encoding.UTF8.GetBytes(json);

        // Write to a temp file in the same directory, flush to disk, then swap it into place.
        // Writing over the live file directly means a crash or power loss between truncate and
        // completion leaves users.dat truncated -- LoadUsers then fails to decrypt, returns an
        // empty list, and every user is locked out with no on-disk copy to recover from.
        // File.Replace also leaves the previous good file behind as .bak.
        string tempPath   = DbPath + ".tmp";
        string backupPath = DbPath + ".bak";

        try
        {
            using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
            {
                fs.Write(payload, 0, payload.Length);
                fs.Flush(flushToDisk: true);
            }

            // Tighten the temp file BEFORE it becomes the live DB, so there is no window in
            // which users.dat exists with a umask-derived permissive mode.
            if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                File.SetUnixFileMode(tempPath, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                               UnixFileMode.GroupRead);   // 640

            if (File.Exists(DbPath))
            {
                // Atomic swap, keeping the prior contents as a backup.
                File.Replace(tempPath, DbPath, backupPath, ignoreMetadataErrors: true);
                if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                    File.SetUnixFileMode(backupPath, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                                     UnixFileMode.GroupRead);   // 640
            }
            else
            {
                File.Move(tempPath, DbPath);
            }
        }
        finally
        {
            // Runs on the failure path too, which is the point: ReadOnly was cleared at the top
            // of this method, and if the write threw, the tail below would never run and the
            // database would stay unguarded until the next *successful* write. On failure
            // DbPath is still the previous good file (we only ever wrote the temp), so
            // re-applying the attribute re-guards valid data.
            try
            {
                // Drop any stale temp file - it holds a full copy of the database.
                if (File.Exists(tempPath)) File.Delete(tempPath);

                if (File.Exists(DbPath))
                {
                    File.SetAttributes(DbPath, File.GetAttributes(DbPath) | FileAttributes.ReadOnly);
                    // On Linux also enforce 640 - a fresh file can otherwise land with a
                    // permissive umask.
                    if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                        File.SetUnixFileMode(DbPath, UnixFileMode.UserRead | UnixFileMode.UserWrite |
                                                     UnixFileMode.GroupRead);   // 640
                }
            }
            catch (Exception ex)
            {
                // Never let cleanup mask the original exception.
                ServiceLogger.Warn($"[DB] Post-write cleanup was incomplete: {ex.Message}");
            }
        }
    }

    // -----------------------------------------------------------------------
    // DB IPC COMMAND DISPATCHER
    // Called by FirewallWorkerService when a request starts with "DB:"
    // Commands: RENEW_PASSKEY_TOKEN | UPDATE_SIGN_COUNT | ADD_PASSKEY, and in the TOTP build only
    // BURN_TOTP_TOKEN | CONSUME_TOTP | SET_PASSKEY_TOKEN
    // -----------------------------------------------------------------------
    internal static string ProcessDbRequest(string command)
    {
        var parts = command.Split('|');
        string op = parts[0].Trim().ToUpperInvariant();
        try
        {
            return op switch
            {
#if ALLOW_TOTP
                "BURN_TOTP_TOKEN"     when parts.Length == 2 => BurnTotpToken(parts[1].Trim()),
                "CONSUME_TOTP"        when parts.Length == 4 => TotpReplayProtection.Consume(
                    parts[1].Trim(), parts[2].Trim(), parts[3].Trim(),
                    AcquireDbLock, LoadUsers, SaveUsers, DateTimeOffset.UtcNow),
                // Mints a registration-ready token after a TOTP login. Only the TOTP build's
                // /auth route calls it, so the passkey-only build has no such verb: in that build
                // it would let a compromised MFAWeb enrol its own passkey on any account that
                // does not have one yet.
                "SET_PASSKEY_TOKEN"   when parts.Length == 4 => SetPasskeyToken(parts[1].Trim(), parts[2].Trim(), parts[3].Trim()),
#endif
                "RENEW_PASSKEY_TOKEN" when parts.Length == 3 => RenewPasskeyToken(parts[1].Trim(), parts[2].Trim()),
                "UPDATE_SIGN_COUNT"   when parts.Length == 3 => UpdateSignCount(parts[1].Trim(), parts[2].Trim()),
                "ADD_PASSKEY"         when parts.Length == 5 => AddPasskey(parts[1].Trim(), parts[2].Trim(), parts[3].Trim(), parts[4].Trim()),
                _ => "ERROR: Unknown DB command"
            };
        }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[DB] Command '{op}' failed: {ex.Message}");
            return $"ERROR: {ex.Message}";
        }
    }

    // Constant-time comparison for provisioning tokens. These are 256 bits of CSPRNG output and
    // short-lived, so a practical timing attack is not realistic -- but this is the authoritative
    // side of the privilege boundary, and comparing secrets with '==' short-circuits on the first
    // differing byte. Length is not secret (all tokens are the same length).
    private static bool TokenEquals(string? a, string? b)
    {
        if (a is null || b is null) return false;
        return CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(a), Encoding.UTF8.GetBytes(b));
    }

    // Only reachable from MFAWeb's /setup route, which is itself compiled out without the flag.
    // Dropping it here too keeps the privileged IPC parser to exactly the verbs a passkey-only
    // deployment can actually use.
#if ALLOW_TOTP
    private static string BurnTotpToken(string token)
    {
        using var lk = AcquireDbLock();
        if (lk == null) return "ERROR: DB lock timeout";

        var users = LoadUsers();
        var user = users.FirstOrDefault(u => TokenEquals(u.ProvisioningToken, token));
        if (user == null || user.ProvisioningExpiresUtc == null || DateTime.UtcNow > user.ProvisioningExpiresUtc)
            return "ERROR: Token not found or expired";

        user.ProvisioningToken      = null;
        user.ProvisioningExpiresUtc = null;
        user.TotpConfirmed          = true;
        SaveUsers(users);
        ServiceLogger.Log($"[DB] TOTP provisioning token burned for '{user.Username}'");
        return "SUCCESS";
    }
#endif  // ALLOW_TOTP

    // Atomically burns the old passkey provisioning token (e.g. from the email link) and
    // issues a fresh short-lived, registration-ready one, so the email link becomes worthless
    // and only the in-page token can complete registration.
    //
    // The enrolment password is checked here, against the stored hash, not only in MFAWeb. This
    // is what sets PasskeyRegistrationReady, so trusting MFAWeb's check let code running as the
    // web account enrol its own passkey on any account that had a live provisioning token and no
    // passkey yet. The password arrives base64-encoded (UTF-8), since it may contain '|'.
    private static string RenewPasskeyToken(string oldToken, string passwordBase64)
    {
        string? password = DecodeEnrolmentPassword(passwordBase64);
        if (password == null) return "ERROR: Invalid password";

        using var lk = AcquireDbLock();
        if (lk == null) return "ERROR: DB lock timeout";

        var users = LoadUsers();
        var user = users.FirstOrDefault(u => TokenEquals(u.PasskeyProvisioningToken, oldToken));
        if (user == null || user.PasskeyProvisioningExpiresUtc == null || DateTime.UtcNow > user.PasskeyProvisioningExpiresUtc)
            return "ERROR: Token not found or expired";
        if (user.PasskeyCredentials.Count > 0)
            return "ERROR: User already has passkeys";
        if (!EnrolmentPasswordMatches(user, password))
        {
            ServiceLogger.Warn($"[SECURITY] Rejected passkey token renewal for '{user.Username}': password does not match");
            return "ERROR: Invalid password";
        }

        string newToken = Convert.ToBase64String(RandomNumberGenerator.GetBytes(32))
            .Replace('+', '-').Replace('/', '_').TrimEnd('=');
        user.PasskeyProvisioningToken      = newToken;
        user.PasskeyProvisioningExpiresUtc = DateTime.UtcNow.AddMinutes(5);
        user.PasskeyRegistrationReady      = true;   // password verified above
        SaveUsers(users);
        ServiceLogger.Log($"[DB] Passkey provisioning token renewed for '{user.Username}' (old token invalidated)");
        return newToken;
    }

    // MFAWeb refuses longer passwords before asking (see IpcFirewallClient.MaxEnrolmentPasswordBytes),
    // and the whole request is capped at 1024 bytes anyway.
    internal const int MaxEnrolmentPasswordBytes = 256;

    // Null for anything that is not base64 of 1-256 bytes of valid UTF-8.
    internal static string? DecodeEnrolmentPassword(string passwordBase64)
    {
        byte[] bytes;
        try { bytes = Convert.FromBase64String(passwordBase64); }
        catch (FormatException) { return null; }
        if (bytes.Length == 0 || bytes.Length > MaxEnrolmentPasswordBytes) return null;
        try { return new UTF8Encoding(false, true).GetString(bytes); }
        catch (DecoderFallbackException) { return null; }
    }

    // BCrypt.Verify throws rather than returning false on an empty or malformed hash, and the hash
    // is cleared once a passkey is registered.
    internal static bool EnrolmentPasswordMatches(UserEntry user, string password)
    {
        if (string.IsNullOrEmpty(user.PasswordHash)) return false;
        try { return BCrypt.Net.BCrypt.Verify(password, user.PasswordHash); }
        catch (Exception ex) when (ex is BCrypt.Net.SaltParseException or ArgumentException) { return false; }
    }

#if ALLOW_TOTP
    // MFAWeb mints a 32-byte base64url token valid for 10 minutes; accept nothing weaker or longer.
    private static readonly TimeSpan MaxPostLoginTokenLifetime = TimeSpan.FromMinutes(10);
    private static readonly Regex PostLoginTokenPattern = new(@"^[A-Za-z0-9_-]{43,128}\z");

    private static string SetPasskeyToken(string username, string pkToken, string expiresUtcIso)
    {
        if (!PostLoginTokenPattern.IsMatch(pkToken))
            return "ERROR: Invalid token";
        if (!DateTime.TryParse(expiresUtcIso, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out var expiresUtc))
            return "ERROR: Invalid expiry date";
        expiresUtc = expiresUtc.ToUniversalTime();
        if (expiresUtc <= DateTime.UtcNow)
            return "ERROR: Invalid expiry date";
        if (expiresUtc > DateTime.UtcNow + MaxPostLoginTokenLifetime)
            expiresUtc = DateTime.UtcNow + MaxPostLoginTokenLifetime;

        using var lk = AcquireDbLock();
        if (lk == null) return "ERROR: DB lock timeout";

        var users = LoadUsers();
        var user = users.FirstOrDefault(u => u.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
        if (user == null) return "ERROR: User not found";
        if (user.PasskeyCredentials.Count > 0) return "ERROR: User already has passkeys";

        user.PasskeyProvisioningToken      = pkToken;
        user.PasskeyProvisioningExpiresUtc = expiresUtc;
        user.PasskeyRegistrationReady      = true;   // issued only after a successful login
        SaveUsers(users);
        ServiceLogger.Log($"[DB] Passkey provisioning token set for '{username}'");
        return "SUCCESS";
    }
#endif

    private static string UpdateSignCount(string credentialId, string newCountStr)
    {
        if (!uint.TryParse(newCountStr, out uint newCount))
            return "ERROR: Invalid sign count";

        using var lk = AcquireDbLock();
        if (lk == null) return "ERROR: DB lock timeout";

        var users = LoadUsers();
        foreach (var user in users)
        {
            var cred = user.PasskeyCredentials.FirstOrDefault(c => c.CredentialId == credentialId);
            if (cred != null)
            {
                // Compare-and-only-increase, not a blind overwrite: two concurrent logins with
                // the same cloned credential each read the count before either writes, so a
                // blind overwrite lets the second silently clobber the first and loses the
                // non-increasing-count signal that would flag the clone. A rejection here is
                // itself informative, not just a no-op.
                if (newCount <= cred.SignCount)
                {
                    // SignCount is a uint, so stored=0 forces received=0 too -- this branch, not a
                    // regression. Most platform authenticators (Windows Hello, iCloud Keychain,
                    // Android) never implement a counter and always report 0, so this is routine,
                    // not a clone signal; only a *nonzero* count that fails to advance is one.
                    if (cred.SignCount == 0)
                        ServiceLogger.Debug($"[DB] Credential '{credentialId}' reports no sign counter (0).");
                    else
                        ServiceLogger.Warn($"[SECURITY] Rejected non-increasing sign count for credential " +
                            $"'{credentialId}': stored={cred.SignCount}, received={newCount}.");
                    return "SUCCESS"; // detection, not prevention -- do not block the login over this
                }
                cred.SignCount = newCount;
                SaveUsers(users);
                ServiceLogger.Log($"[DB] Sign count updated for credential '{credentialId}'");
                return "SUCCESS";
            }
        }
        return "ERROR: Credential not found";
    }

    private static string AddPasskey(string provToken, string credentialId, string publicKey, string signCountStr)
    {
        if (!uint.TryParse(signCountStr, out uint signCount))
            return "ERROR: Invalid sign count";

        using var lk = AcquireDbLock();
        if (lk == null) return "ERROR: DB lock timeout";

        var users = LoadUsers();
        var user = users.FirstOrDefault(u => TokenEquals(u.PasskeyProvisioningToken, provToken));
        if (user == null || user.PasskeyProvisioningExpiresUtc == null || DateTime.UtcNow > user.PasskeyProvisioningExpiresUtc)
            return "ERROR: Provisioning token not found or expired";
        // Gate in the database writer: an emailed provisioning token is not registration-ready
        // until the password has been verified (RenewPasskeyToken) or it was minted
        // post-login (SetPasskeyToken, TOTP build only). Blocks registering a passkey from a
        // leaked copy of the emailed link without the password. (The password is in the same
        // email, so this does not protect against a compromised mailbox; see INSTALL.md.)
        if (!user.PasskeyRegistrationReady)
        {
            ServiceLogger.Warn($"[DB] Rejected passkey registration for '{user.Username}': token not password-verified");
            return "ERROR: Registration not authorized";
        }
        // One passkey per account, enforced here as well as where tokens are minted: this is the
        // write that adds the credential, so it must not rely on an earlier check alone.
        if (user.PasskeyCredentials.Count > 0)
        {
            ServiceLogger.Warn($"[DB] Rejected passkey registration for '{user.Username}': account already has a passkey");
            return "ERROR: User already has passkeys";
        }

        // MFAWeb already checks this, but against an earlier LoadUsers snapshot -- two
        // registrations racing the same credential ID (vanishingly unlikely, but cheap to close)
        // could both pass that and reach this authoritative writer. Re-check under the lock.
        if (users.Any(u => u.PasskeyCredentials.Any(c => c.CredentialId == credentialId)))
        {
            ServiceLogger.Error($"[SECURITY] Rejected passkey registration for '{user.Username}': " +
                $"credential ID already registered to another account.");
            return "ERROR: Credential already registered";
        }

        user.PasskeyCredentials.Add(new StoredPasskeyCredential
        {
            CredentialId  = credentialId,
            PublicKey     = publicKey,
            SignCount     = signCount,
            RegisteredUtc = DateTime.UtcNow
        });
        user.PasskeyProvisioningToken      = null;
        user.PasskeyProvisioningExpiresUtc = null;
        user.PasskeyRegistrationReady      = false;
        // The enrollment password's only job is proving identity for this one registration --
        // in a build with TOTP confirmed for this account, it doubles as the account's ongoing
        // login credential (checked on every /auth request), so only burn it where that's not
        // the case. Same condition the expiry sweep below uses, for the same reason.
        if (!user.TotpConfirmed) user.PasswordHash = "";
        SaveUsers(users);
        ServiceLogger.Log($"[DB] Passkey credential registered for '{user.Username}'");
        ServiceMail.QueuePasskeyNotice(_config, user.Username, DateTime.UtcNow);
        return "SUCCESS";
    }

    private static IDisposable? AcquireDbLock()
    {
        try { return DbFileLock.TryAcquire(DbPath, TimeSpan.FromSeconds(10)); }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ServiceLogger.Error($"[DB LOCK] Could not open the database lock file: {ex.Message}");
            return null;
        }
    }

}

#if ALLOW_TOTP
// Keep the read/check/write in one synchronous critical section: two requests must never both
// accept the same or an older step.
// The callbacks use the existing authoritative DB lock and atomic, flushed save.
internal static class TotpReplayProtection
{
    internal static string Consume(string username, string timeStepText, string secretFingerprint,
        Func<IDisposable?> acquireLock, Func<List<UserEntry>> loadUsers,
        Action<List<UserEntry>> saveUsers, DateTimeOffset utcNow)
    {
        if (!long.TryParse(timeStepText, System.Globalization.NumberStyles.None,
                System.Globalization.CultureInfo.InvariantCulture, out long timeStep))
            return "ERROR: Invalid TOTP time step";

        // Match Otp.NET's default 30-second period and MFAWeb's +/- one-step window.
        // An old queued request or a forged far-future watermark must fail closed.
        long currentStep = utcNow.ToUnixTimeSeconds() / 30;
        if (timeStep < currentStep - 1 || timeStep > currentStep + 1)
            return "ERROR: TOTP time step expired";

        using var dbLock = acquireLock();
        if (dbLock == null) return "ERROR: DB lock timeout";

        var users = loadUsers();
        var user = users.FirstOrDefault(u => u.Username.Equals(username, StringComparison.OrdinalIgnoreCase));
        if (user == null || !user.TotpConfirmed || string.IsNullOrWhiteSpace(user.TotpSecret))
            return "ERROR: TOTP not enrolled";

        string currentFingerprint = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(user.TotpSecret)));
        if (!CryptographicOperations.FixedTimeEquals(Encoding.UTF8.GetBytes(currentFingerprint),
                Encoding.UTF8.GetBytes(secretFingerprint)))
            return "ERROR: TOTP enrollment changed";

        if (user.LastAcceptedTotpTimeStep.HasValue && timeStep <= user.LastAcceptedTotpTimeStep.Value)
            return "ERROR: TOTP time step already consumed";

        // Older files have no recorded use. The first accepted step establishes the
        // watermark, and every model preserves it across future writes and restarts.
        user.LastAcceptedTotpTimeStep = timeStep;
        saveUsers(users); // A failed save throws; the caller must not authorize access.
        return "SUCCESS";
    }
}
#endif

// -----------------------------------------------------------------------
// CERTIFICATE MONITOR SERVICE
// Watches the site's TLS certificate -- the Windows store, or HttpsCert:PemPath on Linux -- and
// emails the admins before it expires. Lives here (not in MFAWeb) so the alert still fires in
// the exact failure mode we care about: when no usable cert exists and MFAWeb can't serve HTTPS.
// -----------------------------------------------------------------------
public class CertificateMonitorService : BackgroundService
{
    private readonly IConfiguration _config;
    private readonly string _hostname;
    private readonly StoreName _storeName;
    private readonly StoreLocation _storeLocation;
    private readonly int _warnDays;
    private readonly TimeSpan _checkInterval;
    private DateTime _lastEmailUtc = DateTime.MinValue;

    public CertificateMonitorService(IConfiguration config)
    {
        _config = config;
        _hostname = config["HttpsCert:Subject"]
            ?? new Uri(config["AppUrl"] ?? "https://localhost").Host;
        _storeName = Enum.TryParse<StoreName>(config["HttpsCert:Store"], ignoreCase: true, out var sn)
            ? sn : StoreName.My;
        _storeLocation = Enum.TryParse<StoreLocation>(config["HttpsCert:Location"], ignoreCase: true, out var sl)
            ? sl : StoreLocation.LocalMachine;
        _warnDays = int.TryParse(config["CertAlert:WarnDays"], out var w) ? w : 20;
        int hours = int.TryParse(config["CertAlert:CheckIntervalHours"], out var h) && h >= 1 ? h : 12;
        _checkInterval = TimeSpan.FromHours(hours);
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        // Prefer to stay quiet in a duplicate -- two of every warning helps nobody -- but do not
        // let that suppress the alert entirely if the endpoint never becomes available. An
        // expired certificate means no passkey ceremony and therefore a total lockout, which is
        // precisely what this alert exists to warn about.
        try
        {
            await IpcOwnership.Claimed.WaitAsync(IpcOwnership.MaxWait, stoppingToken);
        }
        catch (TimeoutException)
        {
            ServiceLogger.Warn(
                $"[CERT] IPC endpoint not owned after {IpcOwnership.MaxWait.TotalMinutes:0} minutes - " +
                "monitoring anyway so certificate expiry is still reported.");
        }

        // The certificate store is a Windows concept. On Linux the certificate is a PEM file,
        // so watch that instead -- this alert must work on BOTH platforms. An expired cert on a
        // passkey-only deployment is a lockout, not an inconvenience: browsers refuse WebAuthn
        // on an invalid certificate, so nobody can authenticate and nobody can open the
        // firewall. Silently having no expiry warning on Linux was the worst of the three gaps.
        bool onWindows = RuntimeInformation.IsOSPlatform(OSPlatform.Windows);
        string? pemPath = _config["HttpsCert:PemPath"];

        if (!onWindows && string.IsNullOrWhiteSpace(pemPath))
        {
            ServiceLogger.Warn("[CERT] Monitor disabled: set HttpsCert:PemPath to the certificate " +
                               "MFAWeb serves (e.g. /etc/letsencrypt/live/<domain>/fullchain.pem) " +
                               "to receive expiry warnings on this platform.");
            return;
        }

        ServiceLogger.Log(onWindows
            ? $"[CERT] Monitor started for '{_hostname}' in {_storeLocation}/{_storeName}; " +
              $"warn at {_warnDays} day(s), checking every {_checkInterval.TotalHours:0}h."
            : $"[CERT] Monitor started for '{pemPath}'; warn at {_warnDays} day(s), " +
              $"checking every {_checkInterval.TotalHours:0}h.");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                if (onWindows) CheckOnce();
                else           CheckPemOnce(pemPath!);
            }
            catch (Exception ex) { ServiceLogger.Error($"[CERT] Check failed: {ex.Message}"); }

            try { await Task.Delay(_checkInterval, stoppingToken); }
            catch (TaskCanceledException) { break; }
        }
    }

    // Linux/macOS equivalent of CheckOnce: inspect the PEM file MFAWeb actually serves.
    private void CheckPemOnce(string pemPath)
    {
        if (!File.Exists(pemPath))
        {
            ServiceLogger.Warn($"[CERT] Certificate file '{pemPath}' does not exist.");
            MaybeEmail($"[MFA] TLS certificate MISSING for {_hostname}",
                $"The certificate file '{pemPath}' does not exist on this server.\n" +
                "MFAWeb cannot serve HTTPS, so passkey sign-in is impossible and no firewall\n" +
                "access can be granted until a valid certificate is in place.");
            return;
        }

        X509Certificate2 cert;
        try { cert = X509CertificateLoader.LoadCertificateFromFile(pemPath); }
        catch (Exception ex)
        {
            ServiceLogger.Error($"[CERT] Could not read '{pemPath}': {ex.Message}");
            MaybeEmail($"[MFA] TLS certificate UNREADABLE for {_hostname}",
                $"The certificate file '{pemPath}' could not be parsed: {ex.Message}");
            return;
        }

        using (cert)
        {
            int days = (int)Math.Floor((cert.NotAfter - DateTime.Now).TotalDays);
            if (days < 0)
            {
                ServiceLogger.Warn($"[CERT] Certificate '{pemPath}' EXPIRED {-days} day(s) ago ({cert.NotAfter:yyyy-MM-dd}).");
                MaybeEmail($"[MFA] TLS certificate EXPIRED for {_hostname}",
                    $"The certificate at '{pemPath}' expired on {cert.NotAfter:yyyy-MM-dd HH:mm}.\n\n" +
                    "Passkey sign-in is now IMPOSSIBLE: browsers refuse WebAuthn on an invalid\n" +
                    "certificate, so no user can authenticate and no firewall rule can be opened.\n" +
                    "Renew immediately.");
            }
            else if (days <= _warnDays)
            {
                ServiceLogger.Warn($"[CERT] Certificate '{pemPath}' expires in {days} day(s) ({cert.NotAfter:yyyy-MM-dd}).");
                MaybeEmail($"[MFA] TLS certificate expires in {days} day(s) for {_hostname}",
                    $"The certificate at '{pemPath}' expires on {cert.NotAfter:yyyy-MM-dd HH:mm} ({days} day(s)).\n\n" +
                    "If it lapses, passkey sign-in stops working entirely and no firewall access\n" +
                    "can be granted. Confirm the ACME client is renewing on schedule.");
            }
            else
            {
                ServiceLogger.Debug($"[CERT] '{pemPath}' healthy; expires {cert.NotAfter:yyyy-MM-dd} ({days} days).");
                _lastEmailUtc = DateTime.MinValue; // reset throttle so the next problem alerts immediately
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private void CheckOnce()
    {
        var (found, notAfter, thumbprint) = InspectNewestCert();
        if (!found)
        {
            ServiceLogger.Warn($"[CERT] No certificate matching '{_hostname}' found in {_storeLocation}/{_storeName}.");
            MaybeEmail($"[MFA] TLS certificate MISSING for {_hostname}",
                $"No certificate matching '{_hostname}' was found in {_storeLocation}\\{_storeName} on this server.\n" +
                "MFAWeb cannot serve HTTPS until a valid certificate is installed.");
            return;
        }

        // X509 NotAfter is local time.
        int days = (int)Math.Floor((notAfter - DateTime.Now).TotalDays);
        if (days < 0)
        {
            ServiceLogger.Warn($"[CERT] Certificate for '{_hostname}' EXPIRED {-days} day(s) ago ({notAfter:yyyy-MM-dd}).");
            MaybeEmail($"[MFA] TLS certificate EXPIRED for {_hostname}",
                $"The certificate for '{_hostname}' (thumbprint {thumbprint}) expired on {notAfter:yyyy-MM-dd HH:mm}.\n" +
                "MFAWeb cannot serve valid HTTPS until it is renewed.");
        }
        else if (days <= _warnDays)
        {
            ServiceLogger.Warn($"[CERT] Certificate for '{_hostname}' expires in {days} day(s) ({notAfter:yyyy-MM-dd}).");
            MaybeEmail($"[MFA] TLS certificate expires in {days} day(s) for {_hostname}",
                $"The certificate for '{_hostname}' (thumbprint {thumbprint}) expires on {notAfter:yyyy-MM-dd HH:mm} — " +
                $"{days} day(s) from now.\nRenew it before then to avoid an outage.");
        }
        else
        {
            ServiceLogger.Debug($"[CERT] Certificate for '{_hostname}' healthy: {days} day(s) remaining ({notAfter:yyyy-MM-dd}).");
            _lastEmailUtc = DateTime.MinValue; // reset throttle so the next problem alerts immediately
        }
    }

    // Newest (latest-expiring) cert whose CN or SAN matches the hostname, ignoring
    // validity dates so we can report an already-expired cert rather than "missing".
    [SupportedOSPlatform("windows")]
    private (bool found, DateTime notAfter, string thumbprint) InspectNewestCert()
    {
        using var store = new X509Store(_storeName, _storeLocation);
        store.Open(OpenFlags.OpenExistingOnly | OpenFlags.ReadOnly);

        var matching = new List<X509Certificate2>();
        foreach (var cert in store.Certificates)
        {
            bool matches;
            try { matches = cert.MatchesHostname(_hostname); }
            catch { matches = false; }
            if (matches) matching.Add(cert);
        }
        // First MFAWeb's own choice (SelectBestCertificate: private key, valid now, trusted chain
        // preferred; Shared/CertTrust.cs), so this watches the certificate actually served. Only
        // when MFAWeb would find none is the same preference applied ignoring validity dates, so
        // an expired certificate is reported as expired; and with no private key on any of them,
        // all matching certificates are considered, so the alert still names one.
        var now = DateTime.Now;
        var (best, _) = CertTrust.PickPreferred(
            matching.Where(c => c.HasPrivateKey && c.NotBefore <= now && c.NotAfter >= now),
            c => CertTrust.ChainsToTrustedRoot(c));
        if (best is null)
        {
            var withKey = matching.Where(c => c.HasPrivateKey).ToList();
            (best, _) = CertTrust.PickPreferred(withKey.Count > 0 ? withKey : matching,
                                                c => CertTrust.ChainsToTrustedRoot(c, ignoreTime: true));
        }
        return best is null ? (false, default, "") : (true, best.NotAfter, best.Thumbprint);
    }

    // At most one email per 24h while a problem persists; reset to immediate once healthy.
    private void MaybeEmail(string subject, string body)
    {
        if (DateTime.UtcNow - _lastEmailUtc < TimeSpan.FromHours(24)) return;
        if (SendEmail(subject, body)) _lastEmailUtc = DateTime.UtcNow;
    }

    private bool SendEmail(string subject, string body)
    {
        return ServiceMail.SendToAdmin(_config, "CERT", subject, body + "\n\n-- MFAService certificate monitor");
    }
}

public class UserEntry
{
    public string Username { get; set; } = string.Empty;
    public string PasswordHash { get; set; } = string.Empty;
    public string TotpSecret { get; set; } = string.Empty;
    // True once the user has visited the setup page and scanned their QR code.
    // MFAAdmin sets this to false on add/reprovision; BurnTotpToken sets it to true.
    public bool TotpConfirmed { get; set; } = false;
    public long? LastAcceptedTotpTimeStep { get; set; }
    public string? ProvisioningToken { get; set; }
    public DateTime? ProvisioningExpiresUtc { get; set; }
    public List<StoredPasskeyCredential> PasskeyCredentials { get; set; } = new();
    public string? PasskeyProvisioningToken { get; set; }
    public DateTime? PasskeyProvisioningExpiresUtc { get; set; }
    // True only after the password has been verified (RenewPasskeyToken) or for a
    // token minted post-login (SetPasskeyToken, TOTP build only). The emailed provisioning
    // token is NOT registration-ready. AddPasskey enforces this so a leaked copy of the link
    // alone cannot register a credential without passing the password gate.
    public bool PasskeyRegistrationReady { get; set; } = false;
}

public class StoredPasskeyCredential
{
    public string CredentialId { get; set; } = string.Empty;   // base64url
    public string PublicKey { get; set; } = string.Empty;      // base64url (COSE)
    public uint SignCount { get; set; }
    public DateTime RegisteredUtc { get; set; }
}
