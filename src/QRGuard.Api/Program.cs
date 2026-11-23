using System.Diagnostics;
using System.Text.Json;
using System.Text.Json.Serialization;
using QRGuard.Api.Endpoints;
using QRGuard.Api.Services;
using QRGuard.Core.Analyzers;
using QRGuard.Core.Engines;
using QRGuard.Core.ML;
using QRGuard.Core.Parsing;
using QRGuard.Core.Security;

var skipBrowser = args.Any(a => a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase) ||
                              a.Equals("--no-browser=true", StringComparison.OrdinalIgnoreCase)) ||
                  string.Equals(Environment.GetEnvironmentVariable("QRGUARD_NO_BROWSER"), "1", StringComparison.Ordinal);

var hostArgs = args
    .Where(a => !a.Equals("--no-browser", StringComparison.OrdinalIgnoreCase) &&
                !a.Equals("--no-browser=true", StringComparison.OrdinalIgnoreCase))
    .ToArray();

var baseWwwRoot = Path.Combine(AppContext.BaseDirectory, "wwwroot");
var builder = Directory.Exists(baseWwwRoot)
    ? WebApplication.CreateBuilder(new WebApplicationOptions
    {
        Args = hostArgs,
        ContentRootPath = AppContext.BaseDirectory,
        WebRootPath = baseWwwRoot
    })
    : WebApplication.CreateBuilder(hostArgs);

var hasExplicitUrls =
    hostArgs.Any(a => a.Equals("--urls", StringComparison.OrdinalIgnoreCase) ||
                      a.StartsWith("--urls=", StringComparison.OrdinalIgnoreCase)) ||
    !string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable("ASPNETCORE_URLS"));

if (!hasExplicitUrls)
{
    builder.WebHost.UseUrls("http://localhost:5050");
}

builder.Services.ConfigureHttpJsonOptions(options =>
{
    options.SerializerOptions.PropertyNamingPolicy = JsonNamingPolicy.CamelCase;
    options.SerializerOptions.Converters.Add(new JsonStringEnumConverter());
});

var qrGuardSection = builder.Configuration.GetSection("QRGuard");
var maxRedirectHops = qrGuardSection.GetValue("MaxRedirectHops", 5);
var redirectTimeoutMs = qrGuardSection.GetValue("RedirectTimeoutMs", 5000);
var ruleWeight = qrGuardSection.GetValue("RuleWeight", MethodCHybridEngine.DefaultRuleWeight);
var mlWeight = qrGuardSection.GetValue("MlWeight", MethodCHybridEngine.DefaultMlWeight);
var configuredModelPath = qrGuardSection.GetValue<string>("ModelPath") ?? "data/models/qrguard-url-model.zip";
var configuredExperimentLogPath = qrGuardSection.GetValue<string>("ExperimentLogPath") ?? "data/experiment_logs.jsonl";

var repoRoot = FindRepoRoot(builder.Environment.ContentRootPath);
var resolvedModelPath = ResolveRepoRelativePath(configuredModelPath, builder.Environment.ContentRootPath, repoRoot, requireExistingFile: true);
var resolvedExperimentLogPath = ResolveRepoRelativePath(configuredExperimentLogPath, builder.Environment.ContentRootPath, repoRoot, requireExistingFile: false);

builder.Services.AddSingleton<QrPayloadParser>();
builder.Services.AddSingleton<UrlLexicalAnalyzer>();
builder.Services.AddSingleton<DomainAnalyzer>();
builder.Services.AddSingleton<ShortenerAnalyzer>();
builder.Services.AddSingleton(new SsrfGuard(new SsrfGuardOptions
{
    MaxRedirectHops = maxRedirectHops,
    RequestTimeout = TimeSpan.FromMilliseconds(redirectTimeoutMs)
}));
builder.Services.AddSingleton<RedirectTraceAnalyzer>();
builder.Services.AddSingleton<FeatureExtractor>();
builder.Services.AddSingleton<MethodARuleEngine>();
builder.Services.AddSingleton<EvidenceExplanationBuilder>();
builder.Services.AddSingleton(_ => new MethodBMlEngine(resolvedModelPath));
builder.Services.AddSingleton(sp => new MethodCHybridEngine(
    sp.GetRequiredService<EvidenceExplanationBuilder>(),
    ruleWeight,
    mlWeight));
builder.Services.AddSingleton<QrAnalysisService>();

var app = builder.Build();

app.UseDefaultFiles();
app.UseStaticFiles();

app.MapAnalyzeEndpoints();
app.MapExperimentEndpoints(resolvedExperimentLogPath);

app.Lifetime.ApplicationStarted.Register(() =>
{
    var launchUrl = app.Urls.FirstOrDefault() ?? "http://localhost:5050";
    launchUrl = launchUrl
        .Replace("://0.0.0.0:", "://localhost:", StringComparison.OrdinalIgnoreCase)
        .Replace("://[::]:", "://localhost:", StringComparison.OrdinalIgnoreCase);

    Console.WriteLine($"QRGuard başlatıldı: {launchUrl}");
    Console.WriteLine("Kapatmak için bu pencereyi kapatabilir veya Ctrl + C tuşlarına basabilirsiniz.");

    if (!skipBrowser)
    {
        try
        {
            Process.Start(new ProcessStartInfo(launchUrl) { UseShellExecute = true });
        }
        catch
        {
            // Tarayıcı otomatik açılamasa bile sunucu çalışmaya devam eder.
        }
    }
});

app.Run();

static string? FindRepoRoot(string startDirectory)
{
    var dir = new DirectoryInfo(startDirectory);
    while (dir is not null)
    {
        if (File.Exists(Path.Combine(dir.FullName, "QRGuard.sln")))
        {
            return dir.FullName;
        }

        dir = dir.Parent;
    }

    return null;
}

static string ResolveRepoRelativePath(string configuredPath, string contentRoot, string? repoRoot, bool requireExistingFile)
{
    if (Path.IsPathRooted(configuredPath))
    {
        return configuredPath;
    }

    var candidates = new List<string>
    {
        Path.GetFullPath(configuredPath, AppContext.BaseDirectory),
        Path.GetFullPath(configuredPath, Directory.GetCurrentDirectory()),
        Path.GetFullPath(configuredPath, contentRoot)
    };

    if (!string.IsNullOrWhiteSpace(repoRoot))
    {
        candidates.Add(Path.GetFullPath(configuredPath, repoRoot));
    }

    if (requireExistingFile)
    {
        foreach (var candidate in candidates)
        {
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
    }

    return !string.IsNullOrWhiteSpace(repoRoot)
        ? Path.GetFullPath(configuredPath, repoRoot)
        : candidates[0];
}

public partial class Program { }
