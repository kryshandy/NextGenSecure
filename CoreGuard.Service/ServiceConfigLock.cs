using System.Diagnostics;

namespace CoreGuard.Service;

/// <summary>
/// Verrouille la configuration du service dans le gestionnaire de services (services.msc, sc.exe) tant que la protection
/// tourne : les administrateurs gardent la lecture et le démarrage, mais perdent la modification de la configuration
/// (type de démarrage « Désactivé », chemin de l'exécutable), la suppression, l'arrêt et la modification des droits.
/// Le service (SYSTEM) remet les droits par défaut de Windows juste avant un arrêt autorisé par le mot de passe de
/// protection, ce qui permet ensuite la mise à jour et la désinstallation.
/// Limite : un administrateur peut encore s'approprier l'objet (privilège SeTakeOwnership) ; il faut alors le vouloir
/// délibérément, ce que ni services.msc ni un script banal ne font.
/// </summary>
public static class ServiceConfigLock
{
    // Droits : CC lecture config, DC modification config, LC état, SW dépendants, RP démarrer, WP arrêter, DT pause,
    // LO interroger, CR contrôle utilisateur, SD supprimer, RC lire les droits, WD/WO modifier droits / propriétaire.

    /// <summary>Droits par défaut de Windows pour un service créé par sc.exe (rétablis à l'arrêt autorisé).</summary>
    public const string DefaultSddl =
        "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    /// <summary>Droits pendant la protection : administrateurs en lecture + démarrage seulement.</summary>
    public const string LockedSddl =
        "D:(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCLCSWRPLOCRRC;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)";

    public static bool Lock(string serviceName, out string message) => Apply(serviceName, LockedSddl, out message);

    public static bool Unlock(string serviceName, out string message) => Apply(serviceName, DefaultSddl, out message);

    private static bool Apply(string serviceName, string sddl, out string message)
    {
        if (!OperatingSystem.IsWindows()) { message = "Windows uniquement."; return false; }
        try
        {
            var psi = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "sc.exe"))
            {
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            };
            psi.ArgumentList.Add("sdset");
            psi.ArgumentList.Add(serviceName);
            psi.ArgumentList.Add(sddl);
            using var sc = Process.Start(psi) ?? throw new InvalidOperationException("sc.exe introuvable.");
            string output = sc.StandardOutput.ReadToEnd().Trim();
            if (!sc.WaitForExit(10_000)) { message = "sc.exe ne répond pas."; return false; }
            message = sc.ExitCode == 0 ? "droits du service appliqués" : $"sc.exe sdset : code {sc.ExitCode} {output}";
            return sc.ExitCode == 0;
        }
        catch (Exception ex) when (ex is System.ComponentModel.Win32Exception or InvalidOperationException or IOException)
        {
            message = ex.Message;
            return false;
        }
    }
}
