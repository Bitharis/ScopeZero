using System.Reflection;

namespace ScopeZero.App.Shell;

/// <summary>Startup banner; skipped when output is redirected or --no-splash is given.</summary>
public static class Splash
{
    /// <summary>Gets the application's short slogan.</summary>
    public const string Tagline = "see everything. trust nothing.";

    private static readonly string[] RawLogoLines =
    [
        @"  .---.    ____                        _____",
        @" / .-. \  / ___|  ___ ___  _ __   ___ |__  / ___ _ __ ___",
        @"| ( > ) | \___ \ / __/ _ \| '_ \ / _ \  / / / _ \ '__/ _ \",
        @" \ '-' /   ___) | (_| (_) | |_) |  __/ / /_|  __/ | | (_) |",
        @"  '---'   |____/ \___\___/| .__/ \___/_____\___|_|   \___/",
        @"                          |_|",
    ];

    /// <summary>Gets the rendered ASCII logo lines.</summary>
    public static IReadOnlyList<string> LogoLines { get; } =
        [.. RawLogoLines.Select(line => line.PadRight(RawLogoLines.Max(x => x.Length)))];

    /// <summary>Displays the startup banner unless it has been disabled or no interactive console is available.</summary>
    public static void Show(string[] args)
    {
        if (args.Contains("--no-splash") || Console.IsOutputRedirected || Console.IsInputRedirected)
        {
            return;
        }

        try
        {
            Console.Clear();
            Console.WriteLine();
            foreach (var line in LogoLines)
            {
                Console.Write("  ");
                Write(line, ConsoleColor.Cyan);
                Console.WriteLine();
            }

            var rule = new string('=', LogoLines[0].Length);
            Console.WriteLine();
            WriteLine("  " + rule, ConsoleColor.DarkGray);
            WriteLine("  " + Tagline, ConsoleColor.Yellow);
            WriteLine($"  troubleshooting multi-tool  |  v{Version()}  |  .NET {Environment.Version.Major}", ConsoleColor.Gray);
            WriteLine("  HTTP * DNS * TLS * ports * proxy * plugins", ConsoleColor.DarkGray);
            WriteLine("  " + rule, ConsoleColor.DarkGray);
            Console.WriteLine();
            WriteLine("  loading...  (press any key to skip)", ConsoleColor.DarkGray);

            for (var waited = 0; waited < 3000 && !Console.KeyAvailable; waited += 30)
            {
                Thread.Sleep(30);
            }

            if (Console.KeyAvailable)
            {
                Console.ReadKey(true);
            }

            Console.Clear();
        }
        catch (IOException)
        {
            // No usable console; carry on without a splash.
        }
    }

    private static string Version()
    {
        var info = typeof(Splash).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion;
        return info?.Split('+')[0] ?? "1.0.0";
    }

    private static void Write(string text, ConsoleColor color)
    {
        Console.ForegroundColor = color;
        Console.Write(text);
        Console.ResetColor();
    }

    private static void WriteLine(string text, ConsoleColor color)
    {
        Write(text, color);
        Console.WriteLine();
    }
}
