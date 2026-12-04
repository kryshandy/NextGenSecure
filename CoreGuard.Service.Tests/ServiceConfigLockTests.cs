using System.Text.RegularExpressions;
using CoreGuard.Service;

namespace CoreGuard.Service.Tests;

[TestClass]
public sealed class ServiceConfigLockTests
{
    private static string Rights(string sddl, string trustee) =>
        Regex.Match(sddl, $@"\(A;;([A-Z]+);;;{trustee}\)").Groups[1].Value;

    private static string[] Pairs(string rights) => Enumerable.Range(0, rights.Length / 2).Select(i => rights.Substring(i * 2, 2)).ToArray();

    [TestMethod]
    public void Verrouille_les_administrateurs_en_lecture_et_demarrage()
    {
        string[] admin = Pairs(Rights(ServiceConfigLock.LockedSddl, "BA"));
        foreach (string forbidden in new[] { "DC", "SD", "WD", "WO", "WP", "DT" })
            CollectionAssert.DoesNotContain(admin, forbidden, $"administrateurs : {forbidden} doit être retiré");
        foreach (string kept in new[] { "CC", "LC", "RP", "RC" })
            CollectionAssert.Contains(admin, kept, $"administrateurs : {kept} doit rester (lecture, démarrage)");
    }

    [TestMethod]
    public void SYSTEM_garde_le_droit_de_deverrouiller()
    {
        string[] system = Pairs(Rights(ServiceConfigLock.LockedSddl, "SY"));
        CollectionAssert.Contains(system, "WD", "le service (SYSTEM) doit pouvoir rétablir les droits par défaut");
        CollectionAssert.Contains(system, "DC");
    }

    [TestMethod]
    public void Le_deverrouillage_rend_la_main_aux_administrateurs()
    {
        string[] admin = Pairs(Rights(ServiceConfigLock.DefaultSddl, "BA"));
        foreach (string right in new[] { "DC", "SD", "WD", "WO" })
            CollectionAssert.Contains(admin, right, "droits par défaut de Windows : mise à jour et désinstallation possibles");
    }

    [TestMethod]
    public void Utilisateurs_sans_droit_de_modification_dans_les_deux_cas()
    {
        foreach (string sddl in new[] { ServiceConfigLock.LockedSddl, ServiceConfigLock.DefaultSddl })
            foreach (string trustee in new[] { "IU", "SU" })
            {
                string[] user = Pairs(Rights(sddl, trustee));
                Assert.IsTrue(user.Length > 0);
                foreach (string forbidden in new[] { "DC", "SD", "WD", "WO", "WP", "RP" })
                    CollectionAssert.DoesNotContain(user, forbidden);
            }
    }
}
