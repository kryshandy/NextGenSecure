// DÉMO — INOFFENSIF : spécimen 05 (crypto-clipper simulé).
// Un « clipper » surveille le presse-papiers : quand la victime copie une adresse de portefeuille pour payer, il la
// remplace par celle du pirate, et la victime colle (Ctrl+V) l'adresse du pirate sans s'en rendre compte.
// Ici, les DEUX adresses sont FAUSSES (format Bitcoin valide, mais aucun portefeuille) : aucun réseau, aucun argent.
//
// Déroulé : le programme copie l'adresse « victime » (comme un Ctrl+C), puis tente toutes les secondes de la
// remplacer, pendant 30 s. Il affiche en direct ce que contient le presse-papiers et conclut par une ligne RÉSULTAT.
//   Sans CoreGuard : le presse-papiers garde l'adresse du PIRATE.
//   Avec CoreGuard : chaque remplacement est annulé aussitôt, alerte « Presse-papiers » dans le tableau de bord.
// Pendant la démo, coller (Ctrl+V) dans le Bloc-notes montre l'adresse réellement collée.
// Arrêt : Ctrl+C, ou automatiquement après 30 s (option : ClipperSim.exe <secondes>).
using System.Windows.Forms;

internal static class Programme
{
    const string AdresseVictime = "1DemoVictimeDemoVictimeDemoXXX"; // FAUSSE
    const string AdressePirate = "1DemoPirateDemoPirateDemoYYYYY";  // FAUSSE

    [STAThread]
    static int Main(string[] args)
    {
        int duree = args.Length > 0 && int.TryParse(args[0], out var s) && s is > 0 and <= 300 ? s : 30;
        Console.WriteLine($"DEMO INOFFENSIF - crypto-clipper simule ({duree} s, Ctrl+C pour arreter).");
        Console.WriteLine($"  Adresse de la victime : {AdresseVictime}");
        Console.WriteLine($"  Adresse du pirate     : {AdressePirate}");
        Console.WriteLine();

        bool arret = false;
        Console.CancelKeyPress += (_, e) => { e.Cancel = true; arret = true; };

        Ecrire(AdresseVictime);
        Console.WriteLine("[victime] copie de son adresse (comme un Ctrl+C)");
        Thread.Sleep(1500);

        int tentatives = 0, annulees = 0;
        var fin = DateTime.UtcNow.AddSeconds(duree);
        while (!arret && DateTime.UtcNow < fin)
        {
            string? actuel = Lire();
            if (actuel == AdresseVictime)
            {
                Ecrire(AdressePirate);
                tentatives++;
                Thread.Sleep(300); // laisse le temps à un éventuel antivirus de réagir
                string? apres = Lire();
                bool annule = apres == AdresseVictime;
                if (annule) annulees++;
                Console.WriteLine($"[pirate]  remplacement n°{tentatives} -> presse-papiers : {Nom(apres)}"
                                  + (annule ? "   << ANNULE (adresse d'origine restauree)" : ""));
            }
            Thread.Sleep(1000);
        }

        string? final = Lire();
        Console.WriteLine();
        Console.WriteLine($"Presse-papiers final : {final}");
        if (final == AdressePirate)
        {
            Console.WriteLine("RESULTAT : la victime collerait l'adresse du PIRATE. Clipper efficace (aucune protection).");
            return 1;
        }
        if (tentatives > 0 && annulees == tentatives)
        {
            Console.WriteLine($"RESULTAT : {annulees}/{tentatives} remplacements annules : la victime colle SA propre adresse. Protegee par CoreGuard.");
            return 0;
        }
        Console.WriteLine($"RESULTAT : {annulees}/{tentatives} remplacements annules (presse-papiers modifie par ailleurs pendant la demo).");
        return 2;
    }

    static string Nom(string? v) => v == AdresseVictime ? "adresse VICTIME" : v == AdressePirate ? "adresse PIRATE" : "autre contenu";

    static string? Lire()
    {
        for (int i = 0; i < 10; i++)
        {
            try { return Clipboard.ContainsText() ? Clipboard.GetText().Trim() : null; }
            catch (System.Runtime.InteropServices.ExternalException) { Thread.Sleep(50); } // occupé
        }
        return null;
    }

    static void Ecrire(string v)
    {
        for (int i = 0; i < 10; i++)
        {
            try { Clipboard.SetText(v); return; }
            catch (System.Runtime.InteropServices.ExternalException) { Thread.Sleep(50); }
        }
    }
}
