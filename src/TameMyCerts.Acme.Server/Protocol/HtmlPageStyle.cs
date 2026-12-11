using System.Security.Cryptography;
using System.Text;

namespace TameMyCerts.Acme.Server.Protocol;

/// <summary>
/// The one stylesheet the ACME Server's HTML pages share (the landing page and the profile
/// page), and the Content-Security-Policy that lets exactly that stylesheet apply.
/// </summary>
/// <remarks>
/// The pages are embedded as a <c>&lt;style&gt;</c> element, and the policy allows it by the SHA-256
/// hash of the element's exact contents, computed from <see cref="Css"/> so that editing the
/// stylesheet cannot leave a stale hash. Everything else stays forbidden: no script, no external
/// resource, no <c>'unsafe-inline'</c>. A hash does not permit <c>style</c> attributes, so the markup
/// expresses everything through classes.
/// </remarks>
public static class HtmlPageStyle
{
    /// <summary>The stylesheet: system fonts only, colours as custom properties, light and dark, narrow screens and print.</summary>
    public const string Css = """
        :root {
          color-scheme: light dark;
          --ink: #1d1d1f;
          --muted: #666666;
          --page: #fafafa;
          --surface: #ffffff;
          --head: #f4f4f6;
          --line: #dddddd;
          --accent: #2457c5;
          --ok: #e5f3e8;
          --ok-edge: #2e7d32;
          --amber: #fff3d6;
          --amber-edge: #b26a00;
          --info: #e6eefb;
          --info-edge: #2457c5;
          --refused: #f1f1f1;
          --refused-ink: #6b6b6b;
        }
        @media (prefers-color-scheme: dark) {
          :root {
            --ink: #e8e8ea;
            --muted: #a0a0a6;
            --page: #17181a;
            --surface: #1f2023;
            --head: #2a2b2f;
            --line: #3d3e44;
            --accent: #8ab4ff;
            --ok: #173a21;
            --ok-edge: #6fcf7f;
            --amber: #3f3112;
            --amber-edge: #f0b04a;
            --info: #16294d;
            --info-edge: #8ab4ff;
            --refused: #26272a;
            --refused-ink: #9a9aa0;
          }
        }
        * { box-sizing: border-box; }
        body {
          margin: 0;
          padding: 24px 16px 48px;
          font: 15px/1.5 system-ui, "Segoe UI", sans-serif;
          color: var(--ink);
          background: var(--page);
        }
        main { max-width: 1100px; margin: 0 auto; }
        h1 { margin: 0 0 8px; font-size: 26px; line-height: 1.25; overflow-wrap: anywhere; }
        h2 { margin: 32px 0 8px; padding-bottom: 4px; font-size: 18px; border-bottom: 1px solid var(--line); }
        p { margin: 8px 0; overflow-wrap: anywhere; }
        .muted { color: var(--muted); font-size: 13px; }
        .scroll { max-width: 100%; overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; background: var(--surface); }
        th, td { padding: 6px 10px; border: 1px solid var(--line); text-align: left; vertical-align: top; }
        thead th { background: var(--head); font-size: 13px; font-weight: 600; }
        tbody th { background: var(--head); font-size: 13px; font-weight: 600; }
        table.matrix { table-layout: fixed; width: 100%; }
        .matrix th, .matrix td { overflow-wrap: anywhere; }
        .matrix.cols-2 { min-width: 18em; }
        .matrix.cols-3 { min-width: 27em; }
        .matrix.cols-4 { min-width: 36em; }
        .matrix.cols-5 { min-width: 45em; }
        .matrix.cols-6 { min-width: 54em; }
        .matrix.cols-7 { min-width: 63em; }
        .matrix.cols-8 { min-width: 72em; }
        td.selected { background: var(--ok); box-shadow: inset 3px 0 0 var(--ok-edge); }
        td.ambiguous { background: var(--amber); box-shadow: inset 3px 0 0 var(--amber-edge); }
        td.refused { background: var(--refused); color: var(--refused-ink); }
        .tag {
          display: inline-block;
          margin-left: 4px;
          padding: 0 6px;
          font-size: 11px;
          font-weight: 400;
          color: var(--muted);
          background: var(--surface);
          border: 1px solid var(--line);
          border-radius: 10px;
          white-space: nowrap;
        }
        a { color: var(--accent); }
        .links a + a { margin-left: 16px; }
        .oid {
          color: var(--muted);
          font: 0.85em/1.4 ui-monospace, "Cascadia Mono", Consolas, monospace;
          overflow-wrap: anywhere;
        }
        .usage .oid { display: block; font-weight: 400; }
        .usage .oid.alone { display: inline; }
        .usage + .usage { margin-top: 6px; }
        .lead { font-weight: 400; color: var(--muted); }
        .plus { color: var(--muted); }
        code.url {
          display: block;
          padding: 8px 12px;
          font: 15px/1.4 ui-monospace, "Cascadia Mono", Consolas, monospace;
          background: var(--surface);
          border: 1px solid var(--line);
          overflow-wrap: anywhere;
          user-select: all;
        }
        .advisory {
          margin: 16px 0;
          padding: 8px 12px;
          background: var(--amber);
          border-left: 4px solid var(--amber-edge);
        }
        .renewal {
          margin: 16px 0;
          padding: 8px 12px;
          background: var(--info);
          border-left: 4px solid var(--info-edge);
        }
        .chosen {
          margin: 16px 0;
          padding: 8px 12px;
          background: var(--ok);
          border-left: 4px solid var(--ok-edge);
        }
        dl.facts {
          display: grid;
          grid-template-columns: max-content 1fr;
          gap: 0;
          margin: 16px 0;
          background: var(--surface);
          border: 1px solid var(--line);
        }
        dl.facts dt, dl.facts dd { margin: 0; padding: 6px 12px; border-top: 1px solid var(--line); }
        dl.facts dt:first-of-type, dl.facts dt:first-of-type + dd { border-top: 0; }
        dl.facts dt { font-weight: 600; color: var(--muted); overflow-wrap: anywhere; }
        dl.facts dd { overflow-wrap: anywhere; }
        @media (max-width: 600px) {
          body { padding: 16px 12px 32px; }
          h1 { font-size: 22px; }
          dl.facts { grid-template-columns: 1fr; }
          dl.facts dt { padding-bottom: 0; border-bottom: 0; }
          dl.facts dd { border-top: 0; padding-top: 0; }
          dl.facts dt:not(:first-of-type) { border-top: 1px solid var(--line); }
        }
        @media print {
          body { padding: 0; color: #000000; background: none; }
          main { max-width: none; }
          * { background: none !important; box-shadow: none !important; }
          th, td, dl.facts, code.url { border: 1px solid #000000; }
          .scroll { overflow: visible; }
          .chosen, .advisory, .renewal { border: 1px solid #000000; border-left-width: 4px; }
          .muted, .tag, .oid, .lead, .plus, a { color: #000000; }
          td.refused { color: #000000; }
        }
        """;

    /// <summary>The element contents <see cref="Css"/> is embedded as, between the tags.</summary>
    public static string StyleElement { get; } = "<style>" + Css + "</style>";

    /// <summary>The SHA-256 hash of <see cref="Css"/> in the form a Content-Security-Policy source expression has it.</summary>
    public static string Hash { get; } = "'sha256-" + Convert.ToBase64String(SHA256.HashData(Encoding.UTF8.GetBytes(Css))) + "'";

    /// <summary>
    /// Forbids everything but the page's own markup and its one stylesheet. <c>frame-ancestors</c>,
    /// <c>base-uri</c> and <c>form-action</c> do not fall back to <c>default-src</c>, so each is closed
    /// on its own: no site may frame the page, and it has no base URL to change and no form to submit.
    /// </summary>
    public static string ContentSecurityPolicy { get; } =
        "default-src 'none'; style-src " + Hash + "; frame-ancestors 'none'; base-uri 'none'; form-action 'none'";
}
