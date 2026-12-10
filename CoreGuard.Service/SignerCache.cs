using System.Collections.Concurrent;

namespace CoreGuard.Service;

/// <summary>
/// Cache des signatures des programmes qui lisent les fichiers d'identifiants.
/// <para>
/// Incident du 08/12/2026 : Chrome venait de se mettre à jour ; à son redémarrage, il remplace <c>chrome.exe</c> par la
/// nouvelle version. Une vérification tombée pendant ce remplacement (fichier absent un instant) avait donné « non
/// signé », et ce verdict restait en cache jusqu'au redémarrage du service : Chrome était arrêté à chaque lecture de ses
/// propres cookies et mots de passe, ce qui déconnectait l'utilisateur de ses comptes.
/// </para>
/// Règles : seul un verdict VALIDE est mis en cache, lié à la date et à la taille du fichier (un exécutable remplacé est
/// revérifié) ; un échec n'est jamais mis en cache ; pour un programme qui porte le nom d'un navigateur, un échec est
/// revérifié quelques fois avant d'être retenu (le remplacement dure moins d'une seconde).
/// </summary>
public sealed class SignerCache(Func<string, SignerInfo> verify, Func<string, (DateTime WriteUtc, long Length)?> fileStamp, Action<TimeSpan>? wait = null)
{
    public static readonly int BrowserRetries = 3;
    public static readonly TimeSpan RetryDelay = TimeSpan.FromMilliseconds(500);

    private readonly ConcurrentDictionary<string, (DateTime WriteUtc, long Length, SignerInfo Signer)> _valid = new(StringComparer.OrdinalIgnoreCase);
    private readonly Action<TimeSpan> _wait = wait ?? Thread.Sleep;

    public SignerInfo Get(string imagePath)
    {
        var stamp = fileStamp(imagePath);
        if (stamp is { } s && _valid.TryGetValue(imagePath, out var cached) && cached.WriteUtc == s.WriteUtc && cached.Length == s.Length)
            return cached.Signer;

        int attempts = CredentialAccessPolicy.IsBrowserName(imagePath) ? 1 + BrowserRetries : 1;
        SignerInfo signer = new(false, null);
        for (int i = 0; i < attempts; i++)
        {
            if (i > 0) _wait(RetryDelay);
            signer = SafeVerify(imagePath);
            if (signer.Valid) break;
        }

        // Le fichier a pu changer pendant la vérification : on relit son empreinte pour la mettre en cache
        if (signer.Valid && fileStamp(imagePath) is { } after)
            _valid[imagePath] = (after.WriteUtc, after.Length, signer);
        else
            _valid.TryRemove(imagePath, out _);
        return signer;
    }

    private SignerInfo SafeVerify(string path)
    {
        try { return verify(path); }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return new SignerInfo(false, null); }
    }

    /// <summary>Date de modification et taille du fichier, ou null s'il est introuvable (en cours de remplacement).</summary>
    public static (DateTime WriteUtc, long Length)? Stamp(string path)
    {
        try
        {
            var info = new FileInfo(path);
            return info.Exists ? (info.LastWriteTimeUtc, info.Length) : null;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException or NotSupportedException)
        {
            return null;
        }
    }
}
