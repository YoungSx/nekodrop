// SPDX-License-Identifier: GPL-2.0-only
using System.Text.Json;

namespace NekoDrop.Service;

public sealed partial class Supervisor
{
    internal static List<string> RolloutSelfTest()
    {
        var failures = new List<string>();
        void Check(bool ok, string why) { if (!ok) failures.Add("concurrent rollout: " + why); }
        const string id = @"PCI\VEN_14C3&DEV_7961&SUBSYS_46801A3B&REV_00\TEST";
        Card.Info CardFor(string instance) => new(instance, CardCatalog.MatchActive(instance)!.HardwareId,
            "vendor", "vendor.inf", CardCatalog.MatchActive(instance)!, "MediaTek", Started: true);
        foreach (var raw in new[] { "{}", "{\"Mode\":\"Concurrent\",\"KeepWindowsMac\":false,\"IdleSeconds\":47}",
            "{\"Mode\":\"Concurrent\",\"concurrentOptInCards\":null}" })
        {
            var cfg = JsonSerializer.Deserialize<ServiceConfig>(raw)!;
            bool keepMac = cfg.KeepWindowsMac;
            int idle = cfg.IdleSeconds;
            var saved = new List<string>();
            var s = new Supervisor(cfg, new KnownNetworks(), c => saved.Add(JsonSerializer.Serialize(c)), _ => { });
            s.SetCard(CardFor(id));
            Check(cfg.Mode == NetMode.OnDemand && s.EffectiveMode() == NetMode.OnDemand && !cfg.ConcurrentAllowed(id),
                "fresh and legacy Concurrent settings stay on demand before an explicit selection");
            Check(cfg.KeepWindowsMac == keepMac && cfg.IdleSeconds == idle,
                "migration preserves unrelated preferences");
            Check(saved.Count == 1 && JsonSerializer.Deserialize<ServiceConfig>(saved[0])!.Mode == NetMode.OnDemand,
                "the on-demand migration is saved");
            // Run the actual mode command while paused to avoid hardware work.
            cfg.PausedAfterQuit = true;
            s.SetMode(NetMode.Concurrent);
            Check(cfg.ConcurrentOptInCards.Count == 1 && cfg.Mode == NetMode.Concurrent && s.EffectiveMode() == NetMode.Concurrent,
                "the normal mode selection explicitly enables this board");
            var enabled = JsonSerializer.Deserialize<ServiceConfig>(saved[^1])!;
            Check(enabled.ConcurrentAllowed(id.ToLowerInvariant()) && !enabled.ApplyCardModeDefault(id)
                && enabled.Mode == NetMode.Concurrent, "explicit opt-in survives persisted reload");
            s.SetMode(NetMode.OnDemand);
            Check(cfg.ConcurrentOptInCards.Count == 0 && cfg.Mode == NetMode.OnDemand && s.EffectiveMode() == NetMode.OnDemand,
                "explicit disable clears the opt-in");
            var disabled = JsonSerializer.Deserialize<ServiceConfig>(saved[^1])!;
            Check(!disabled.ConcurrentAllowed(id) && disabled.Mode == NetMode.OnDemand,
                "disabled mode and opt-in state survive reload");
            disabled.Mode = NetMode.Concurrent;
            Check(disabled.ApplyCardModeDefault(id), "a later inherited Concurrent default cannot re-enable the board");
            s.SetMode(NetMode.Concurrent);
            s.SetMode(NetMode.Off);
            Check(cfg.Mode == NetMode.Off && cfg.ConcurrentOptInCards.Count == 0,
                "Off is preserved and also revokes the opt-in");
        }
        foreach (var other in new[] { @"PCI\VEN_8086&DEV_2723", @"PCI\VEN_14C3&DEV_7922",
            @"PCI\VEN_14C3&DEV_7961&SUBSYS_46801A3B&REV_01", @"PCI\VEN_14C3&DEV_7961&SUBSYS_46821A3B&REV_00",
            @"PCI\VEN_14C3&DEV_0608" })
        {
            var cfg = new ServiceConfig();
            var s = new Supervisor(cfg, new KnownNetworks(), _ => { }, _ => { });
            var card = CardFor(other);
            s.SetCard(card);
            Check(cfg.Mode == NetMode.Concurrent && s.EffectiveMode() == CardCatalog.EffectiveMode(NetMode.Concurrent, card.Profile.Capabilities)
                && cfg.ConcurrentOptInCards.Count == 0, "other boards keep their original default and capability behavior");
        }
        foreach (var other in new[] { @"PCI\VEN_14C3&DEV_7961", id.Replace("REV_00", "REV_000"),
            id.Replace("46801A3B", "46821A3B"), id.Replace("REV_00", "REV_01") })
        {
            var cfg = new ServiceConfig();
            Check(!cfg.ApplyCardModeDefault(other) && !cfg.RecordModeChoice(other, NetMode.Concurrent)
                && cfg.ConcurrentOptInCards.Count == 0, "incomplete and near-miss IDs are unaffected");
        }
        return failures;
    }
}
