use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;

use crate::web::assets::StaticAssets;

type Rgb = [f64; 3];

/// An `#rrggbb` or `rgba()` colour, laid over `under` when it is see-through.
fn colour(value: &str, under: Rgb) -> Rgb {
    if let Some(hex) = value.strip_prefix('#') {
        assert_eq!(hex.len(), 6, "{value}");
        return [0, 2, 4].map(|i| f64::from(u8::from_str_radix(&hex[i..i + 2], 16).unwrap()));
    }
    let parts = value
        .strip_prefix("rgba(")
        .and_then(|v| v.strip_suffix(')'));
    let parts = parts.unwrap_or_else(|| panic!("{value} is no colour this test can read"));
    let parts: Vec<f64> = parts.split(", ").map(|n| n.parse().unwrap()).collect();
    mix([parts[0], parts[1], parts[2]], parts[3], under)
}

fn mix(over: Rgb, alpha: f64, under: Rgb) -> Rgb {
    [0, 1, 2].map(|i| over[i] * alpha + under[i] * (1.0 - alpha))
}

/// WCAG 2 contrast ratio.
fn contrast(a: Rgb, b: Rgb) -> f64 {
    let luminance = |c: Rgb| {
        let [r, g, b] = c.map(|c| match c / 255.0 {
            c if c <= 0.040_45 => c / 12.92,
            c => ((c + 0.055) / 1.055).powf(2.4),
        });
        0.2126 * r + 0.7152 * g + 0.0722 * b
    };
    let (a, b) = (luminance(a), luminance(b));
    (a.max(b) + 0.05) / (a.min(b) + 0.05)
}

#[test]
fn both_themes_keep_text_and_controls_readable() {
    const TEXT: f64 = 4.5;
    const SHAPE: f64 = 3.0;
    let file = StaticAssets::get("css/niffler.css").unwrap();
    let css = String::from_utf8(file.data.into_owned()).unwrap();
    let mut rest = css.clone();
    let themes = ["dark", "light"].map(|theme| {
        let head = format!("[data-theme=\"{theme}\"] {{");
        let block = css.split_once(&head).expect(theme).1;
        let block = block.split_once('}').unwrap().0;
        rest = rest.replace(block, "");
        let tokens: BTreeMap<&str, &str> = block
            .split(';')
            .filter_map(|d| d.rsplit("*/").next()?.trim().split_once(": "))
            .collect();
        (theme, tokens)
    });

    // Backgrounds use only colours of the themes, and text only these.
    let literal = Regex::new(r"background[a-z-]*: [^;}]*(#|\brgb|\bhsl)[^;}]*").unwrap();
    let literals: Vec<&str> = literal.find_iter(&rest).map(|m| m.as_str()).collect();
    assert!(literals.is_empty(), "outside the themes: {literals:?}");
    let used = Regex::new(r"[\s;{]color: ([^;}]+)").unwrap();
    let used: BTreeSet<&str> = used
        .captures_iter(&rest)
        .map(|c| c.get(1).unwrap().as_str())
        .collect();
    let checked = [
        "MarkText",
        "inherit",
        "var(--accent)",
        "var(--sev-black-fg)",
        "var(--sev-green)",
        "var(--sev-on)",
        "var(--sev-red)",
        "var(--sev-yellow)",
        "var(--text)",
        "var(--text-dim)",
        "var(--text-faint)",
    ];
    assert_eq!(used, BTreeSet::from(checked), "add new colours below");

    let mut low = Vec::new();
    for (theme, tokens) in &themes {
        let solid = |name: &str| colour(tokens[name], [f64::NAN; 3]);
        let mut check = |fg: &str, what: &str, bg: Rgb, min: f64| {
            let ratio = contrast(solid(fg), bg);
            if ratio.is_nan() || ratio < min {
                low.push(format!(
                    "{theme}: {fg} on {what} is {ratio:.2}, needs {min}"
                ));
            }
        };
        for bg in [
            "--bg",
            "--surface",
            "--surface-2",
            "--surface-hover",
            "--row-alt",
        ] {
            for fg in ["--text", "--text-dim", "--text-faint"] {
                check(fg, bg, solid(bg), TEXT);
            }
            check("--ring", bg, solid(bg), SHAPE);
        }
        for bg in ["--bg", "--surface", "--surface-2"] {
            check("--border-control", bg, solid(bg), SHAPE);
        }
        for bg in ["--bg", "--surface", "--surface-hover", "--row-alt"] {
            check("--accent", bg, solid(bg), TEXT);
        }
        for bg in ["--bg", "--surface"] {
            let tint = colour(tokens["--accent-bg"], solid(bg));
            for fg in ["--accent", "--text", "--text-dim"] {
                check(fg, &format!("--accent-bg over {bg}"), tint, TEXT);
            }
        }
        for tier in ["--sev-red", "--sev-yellow", "--sev-green"] {
            check("--sev-on", tier, solid(tier), TEXT);
            check(tier, "--surface", solid("--surface"), TEXT);
        }
        check("--sev-green", "--row-alt", solid("--row-alt"), TEXT);
        check(
            "--sev-black-fg",
            "--sev-black-bg",
            solid("--sev-black-bg"),
            TEXT,
        );
        check("--sev-black-edge", "--surface", solid("--surface"), SHAPE);
        for status in ["running", "completed", "interrupted", "failed", "none"] {
            let rule = format!(".status-{status} {{ --status: var(");
            let (_, tail) = rest
                .split_once(&rule)
                .expect("every scan status has a colour");
            let tint = solid(tail.split_once(')').unwrap().0);
            let tint = mix(tint, 0.18, solid("--surface"));
            check("--text", status, tint, TEXT);
        }
    }
    assert!(low.is_empty(), "{low:#?}");
}
