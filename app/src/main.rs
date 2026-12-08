#![cfg_attr(windows, windows_subsystem = "windows")] // no console window on Windows

mod analyze;
mod archive;
mod carve;
mod crack;
mod detect;
mod pcap;
mod reverse;
mod secrets;
mod transforms;
mod yara;

use gpui::{
    AnyElement, App, Application, Bounds, ClipboardItem, Context, ExternalPaths, FocusHandle, KeyDownEvent,
    PathPromptOptions, SharedString, Task, TitlebarOptions, Window, WindowBounds, WindowOptions, div, prelude::*, px,
    rgb, size,
};
use std::path::PathBuf;
use transforms::Op;

const MONO: &str = "Noto Sans Mono"; // bundled (assets/fonts, OFL) so tables align on every OS
const MAX_ROWS: usize = 600; // shortcut: plain divs per list; switch to uniform_list for bigger lists
const INPUT_PREVIEW: usize = 8192; // bytes of a loaded file pulled into the CyberChef input

struct Tool {
    name: String,
    url: String,
    note: String,
    builtin: Option<&'static str>, // which native engine covers this tool's job
}

struct Category {
    name: String,
    tools: Vec<Tool>,
}

/// Tools whose capability the native engines reimplement, mapped to the view that does it.
fn builtin_for(name: &str) -> Option<&'static str> {
    Some(match name {
        "Capstone" | "Unicorn" => "Disassembly",
        "Detect It Easy" => "Detect",
        "PEfile" | "LIEF" => "Overview",
        "FLOSS" => "Strings",
        "Capa" => "capa tags",
        "Binwalk" => "Carve",
        "YARA" | "YARA-X" => "YARA",
        "CyberChef" => "CyberChef",
        "Hashcat" | "John the Ripper" => "hash ID",
        "ImHex" => "hex view",
        _ => return None,
    })
}

fn parse_catalog(text: &str) -> Vec<Category> {
    let mut cats: Vec<Category> = Vec::new();
    for line in text.lines().map(str::trim) {
        if let Some(name) = line.strip_prefix("## ") {
            cats.push(Category { name: name.into(), tools: Vec::new() });
        } else if !line.is_empty() && !line.starts_with('#') {
            let mut parts = line.splitn(3, '|').map(str::trim);
            let (name, url) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let cat = cats.last_mut().expect("catalog entry before first category");
            cat.tools.push(Tool { name: name.into(), url: url.into(), note: parts.next().unwrap_or("").into(), builtin: builtin_for(name) });
        }
    }
    cats
}

/// Everything the native engines compute for one file, produced off the UI thread.
struct Bundle {
    report: analyze::Report,
    det: detect::Detections,
    carve: Vec<carve::Hit>,
    emap: Vec<(usize, f64)>,
    yara: Vec<yara::Match>,
    secrets: Vec<secrets::Finding>,
    pcap: Option<Result<pcap::Capture, String>>, // Some only when the file is a pcap
    archive: Option<Result<archive::Archive, String>>, // Some only when the file is a zip/apk
}

fn build_bundle(path: PathBuf) -> Result<Bundle, String> {
    let report = analyze::analyze(&path)?;
    let data = std::fs::read(&path).map_err(|e| e.to_string())?;
    let symbols: Vec<String> = report.imports.iter().chain(&report.exports).cloned().collect();
    Ok(Bundle {
        det: detect::detect(&data, &symbols, &report.strings),
        carve: carve::scan(&data, 400),
        emap: carve::entropy_map(&data, (data.len() / 256).max(256)),
        yara: yara::scan(&data, yara::RULES),
        secrets: secrets::scan(&data, 500),
        pcap: pcap::is_pcap(&data).then(|| pcap::parse(&data, 1000)),
        archive: archive::is_zip(&data).then(|| archive::parse(&data, 1000)),
        report,
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Tab {
    Overview,
    Disasm,
    Strings,
    Detect,
    Carve,
    Yara,
    Secrets,
    Packets,
    Archive,
}
const TABS: &[(Tab, &str)] = &[
    (Tab::Overview, "Overview"),
    (Tab::Disasm, "Disassembly"),
    (Tab::Strings, "Strings"),
    (Tab::Detect, "Detect"),
    (Tab::Carve, "Carve"),
    (Tab::Yara, "YARA"),
    (Tab::Secrets, "Secrets"),
    (Tab::Packets, "Packets"),
    (Tab::Archive, "Archive"),
];

enum View {
    Catalog,
    Reverse(String, Option<Result<reverse::Reversed, String>>),
    Analysis(Option<Result<Bundle, String>>, Tab),
    Chef,
    Crack,
}

struct Toolkit {
    cats: Vec<Category>,
    selected: Option<usize>,
    query: String,
    focus: FocusHandle,
    file: Option<PathBuf>,
    view: View,
    status: Option<String>,
    chef_input: String,
    recipe: Vec<Op>,
    crack_input: String,
    crack_algo: crack::Algo,
    crack_out: Option<String>,
    _job: Option<Task<()>>,
}

fn button(id: impl Into<SharedString>, label: impl Into<SharedString>) -> gpui::Stateful<gpui::Div> {
    div().id(id.into()).px_3().py_1().rounded_md().text_sm().bg(rgb(0x2b3140)).hover(|d| d.bg(rgb(0x3a4256))).cursor_pointer().child(label.into())
}

fn heading(t: impl Into<SharedString>) -> gpui::Div {
    div().pt_3().text_xs().text_color(rgb(0x7aa2f7)).child(t.into())
}

fn mono_block(lines: impl IntoIterator<Item = String>) -> gpui::Div {
    let mut d = div().flex_none().flex().flex_col().p_3().rounded_md().bg(rgb(0x1b1e25)).text_xs().font_family(MONO);
    for l in lines {
        d = d.child(div().min_h(px(14.)).child(l));
    }
    d
}

fn capped(v: &[String]) -> Vec<String> {
    let mut out: Vec<String> = v.iter().take(MAX_ROWS).cloned().collect();
    if v.len() > MAX_ROWS {
        out.push(format!("… {} more", v.len() - MAX_ROWS));
    }
    if out.is_empty() {
        out.push("(none)".into());
    }
    out
}

impl Toolkit {
    fn new(cats: Vec<Category>, cx: &mut Context<Self>) -> Self {
        Toolkit {
            cats,
            selected: None,
            query: String::new(),
            focus: cx.focus_handle(),
            file: None,
            view: View::Catalog,
            status: None,
            chef_input: String::new(),
            recipe: Vec::new(),
            crack_input: String::new(),
            crack_algo: crack::Algo::Md5,
            crack_out: None,
            _job: None,
        }
    }

    fn go(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        self._job = None;
        self.status = None;
        cx.notify();
    }

    fn start_reverse(&mut self, owner: String, repo: String, cx: &mut Context<Self>) {
        let name = format!("{owner}/{repo}");
        self.go(View::Reverse(name.clone(), None), cx);
        self._job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { reverse::reverse(&owner, &repo) }).await;
            this.update(cx, |this, cx| {
                this.view = View::Reverse(name, Some(res));
                cx.notify();
            })
            .ok();
        }));
    }

    fn open_file(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions { files: true, directories: false, multiple: false, prompt: None });
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(mut paths))) = rx.await {
                if let Some(p) = paths.pop() {
                    this.update(cx, |this, cx| this.set_file(p, cx)).ok();
                }
            }
        })
        .detach();
    }

    fn set_file(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        if let Ok(data) = std::fs::read(&path) {
            self.chef_input = String::from_utf8_lossy(&data[..data.len().min(INPUT_PREVIEW)]).into_owned();
        }
        self.file = Some(path);
        self.start_analysis(cx);
    }

    fn start_analysis(&mut self, cx: &mut Context<Self>) {
        let Some(path) = self.file.clone() else { return self.open_file(cx) };
        self.go(View::Analysis(None, Tab::Overview), cx);
        self._job = Some(cx.spawn(async move |this, cx| {
            let res = cx.background_executor().spawn(async move { build_bundle(path) }).await;
            this.update(cx, |this, cx| {
                this.view = View::Analysis(Some(res), Tab::Overview);
                cx.notify();
            })
            .ok();
        }));
    }

    fn start_crack(&mut self, cx: &mut Context<Self>) {
        let target = self.crack_input.trim().to_string();
        if target.is_empty() {
            self.crack_out = Some("Enter a hash first.".into());
            return cx.notify();
        }
        let algo = self.crack_algo;
        // use the loaded file as an extra wordlist (one candidate per line)
        let extra: Vec<String> = self.file.as_ref().and_then(|p| std::fs::read_to_string(p).ok()).map(|s| s.lines().map(str::to_string).take(2_000_000).collect()).unwrap_or_default();
        self.crack_out = Some(format!("Cracking {} as {}…", &target[..target.len().min(16)], algo.name()));
        cx.notify();
        self._job = Some(cx.spawn(async move |this, cx| {
            let rep = cx.background_executor().spawn(async move { crack::crack(&target, algo, &extra, 4) }).await;
            this.update(cx, |this, cx| {
                this.crack_out = Some(match rep.result {
                    Some(w) => format!("FOUND via {}: {:?}   ({} candidates)", rep.method, w, rep.tried),
                    None => format!("Not found. {} ({} candidates tried)", rep.method, rep.tried),
                });
                cx.notify();
            })
            .ok();
        }));
    }

    fn on_key(&mut self, ev: &KeyDownEvent, _: &mut Window, cx: &mut Context<Self>) {
        let ks = &ev.keystroke;
        let edit_target = match self.view {
            View::Chef => Some(&mut self.chef_input),
            View::Crack => Some(&mut self.crack_input),
            _ => None,
        };
        let is_edit = edit_target.is_some();
        let buf = edit_target.unwrap_or(&mut self.query);
        if ks.modifiers.control || ks.modifiers.platform {
            match ks.key.as_str() {
                "v" => {
                    if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                        buf.push_str(if is_edit { &t } else { t.trim() });
                    }
                }
                "o" => return self.open_file(cx),
                _ => return,
            }
            return cx.notify();
        }
        match ks.key.as_str() {
            "backspace" => drop(buf.pop()),
            "enter" if matches!(self.view, View::Crack) => return self.start_crack(cx),
            "enter" if is_edit => buf.push('\n'),
            "escape" if !matches!(self.view, View::Catalog | View::Chef | View::Crack) => return self.go(View::Catalog, cx),
            "escape" if is_edit => {}
            "escape" => self.query.clear(),
            "enter" => match reverse::parse_repo(&self.query) {
                Some((o, r)) => return self.start_reverse(o, r, cx),
                None => return,
            },
            _ => match &ks.key_char {
                Some(c) if !c.chars().any(char::is_control) => buf.push_str(c),
                _ => return,
            },
        }
        cx.notify();
    }

    fn back(&self, cx: &mut Context<Self>) -> impl IntoElement {
        button("back", "← Back (Esc)").on_click(cx.listener(|this, _, _, cx| this.go(View::Catalog, cx)))
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut side = div().id("sidebar").w(px(230.)).h_full().flex_none().overflow_y_scroll().bg(rgb(0x14161b)).p_2().gap_1().flex().flex_col();
        side = side.child(heading("ENGINES").pt_1());
        for (label, id) in [("Analyze file", "nav-an"), ("CyberChef", "nav-chef"), ("Crack hash", "nav-crack")] {
            side = side.child(button(id, label).bg(rgb(0x1f2530)).on_click(cx.listener(move |this, _, _, cx| match id {
                "nav-chef" => this.go(View::Chef, cx),
                "nav-crack" => this.go(View::Crack, cx),
                _ => this.start_analysis(cx),
            })));
        }
        side = side.child(heading("CATALOG").pt_3());
        let total: usize = self.cats.iter().map(|c| c.tools.len()).sum();
        let entries = std::iter::once((None, "All".to_string(), total)).chain(self.cats.iter().enumerate().map(|(i, c)| (Some(i), c.name.clone(), c.tools.len())));
        for (sel, name, n) in entries {
            let active = self.selected == sel && matches!(self.view, View::Catalog);
            side = side.child(
                div()
                    .id(SharedString::from(format!("cat-{name}")))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .cursor_pointer()
                    .flex()
                    .justify_between()
                    .text_sm()
                    .text_color(rgb(if active { 0xffffff } else { 0xa8adb8 }))
                    .when(active, |d| d.bg(rgb(0x2b3140)))
                    .hover(|d| d.bg(rgb(0x232833)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.selected = sel;
                        this.go(View::Catalog, cx);
                    }))
                    .child(name)
                    .child(div().text_color(rgb(0x6b7280)).child(n.to_string())),
            );
        }
        side
    }

    fn render_catalog(&self, cx: &mut Context<Self>) -> (AnyElement, usize) {
        let q = self.query.to_lowercase();
        let mut list = div().id("tools").flex_1().overflow_y_scroll().p_3().flex().flex_col().gap_1();
        let mut shown = 0;
        for (ci, cat) in self.cats.iter().enumerate() {
            if self.selected.is_some_and(|s| s != ci) {
                continue;
            }
            let hits: Vec<&Tool> = cat.tools.iter().filter(|t| q.is_empty() || t.name.to_lowercase().contains(&q) || t.url.to_lowercase().contains(&q)).collect();
            if hits.is_empty() {
                continue;
            }
            list = list.child(heading(cat.name.to_uppercase()));
            for t in hits {
                shown += 1;
                let url = t.url.clone();
                list = list.child(
                    div()
                        .id(SharedString::from(format!("{ci}-{}", t.url)))
                        .px_3()
                        .py_2()
                        .rounded_md()
                        .bg(rgb(0x1b1e25))
                        .hover(|d| d.bg(rgb(0x222631)))
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| match reverse::parse_repo(&url) {
                            Some((o, r)) => this.start_reverse(o, r, cx),
                            None => cx.open_url(&url),
                        }))
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .flex()
                                .gap_2()
                                .items_center()
                                .child(div().text_color(rgb(0xe5e7eb)).child(t.name.clone()))
                                .when_some(t.builtin, |d, b| d.child(div().px_2().rounded_md().text_xs().bg(rgb(0x24402f)).text_color(rgb(0x9ece6a)).child(format!("built-in: {b}")))),
                        )
                        .child(div().text_xs().text_color(rgb(0x7f8796)).child(t.url.clone()))
                        .when(!t.note.is_empty(), |d| d.child(div().text_xs().text_color(rgb(0xe0af68)).child(t.note.clone()))),
                );
            }
        }
        if shown == 0 {
            list = list.child(div().p_4().text_color(rgb(0x7f8796)).child("No matches."));
        }
        (list.into_any_element(), shown)
    }

    fn render_reverse(&self, name: &str, res: Option<&Result<reverse::Reversed, String>>, cx: &mut Context<Self>) -> AnyElement {
        let pane = div().id("reverse").flex_1().overflow_y_scroll().p_4().flex().flex_col().gap_3();
        let muted = |t: String| div().text_sm().text_color(rgb(0x7f8796)).child(t);
        match res {
            None => pane.child(div().flex().child(self.back(cx))).child(div().text_lg().child(name.to_string())).child(muted("Fetching metadata, README and file tree, then writing the prompt…".into())),
            Some(Err(e)) => pane.child(div().flex().child(self.back(cx))).child(div().text_lg().child(name.to_string())).child(div().text_color(rgb(0xf7768e)).child(e.clone())),
            Some(Ok(r)) => {
                let (prompt, gh) = (r.prompt.clone(), format!("https://github.com/{}", r.repo.full_name));
                let gr = gh.replacen("github.com", "gitreverse.com", 1);
                let facts: Vec<String> = [
                    (!r.repo.language.is_empty()).then(|| r.repo.language.clone()),
                    (!r.repo.license.is_empty()).then(|| r.repo.license.clone()),
                    Some(format!("★ {}", r.repo.stars)),
                    Some(format!("{} files", r.repo.tree.len())),
                ]
                .into_iter()
                .flatten()
                .collect();
                let mut text = div().flex().flex_col().p_3().rounded_md().bg(rgb(0x1b1e25)).text_sm();
                for line in r.prompt.lines() {
                    text = text.child(div().min_h(px(14.)).child(line.to_string()));
                }
                pane.child(
                    div()
                        .flex()
                        .gap_2()
                        .child(self.back(cx))
                        .child(button("copy", "Copy prompt").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(prompt.clone()))))
                        .child(button("gh", "GitHub").on_click(move |_, _, cx| cx.open_url(&gh)))
                        .child(button("gr", "gitreverse.com").on_click(move |_, _, cx| cx.open_url(&gr))),
                )
                .child(div().text_lg().child(format!("{} → reverse-engineered prompt", r.repo.full_name)))
                .child(muted(r.repo.description.clone()))
                .child(muted(facts.join("  ·  ")))
                .child(div().text_xs().text_color(rgb(0xe0af68)).child(r.source.clone()))
                .child(text)
            }
        }
        .into_any_element()
    }

    fn render_analysis(&self, res: Option<&Result<Bundle, String>>, tab: Tab, cx: &mut Context<Self>) -> AnyElement {
        let pane = div().id("analysis").flex_1().overflow_y_scroll().p_4().flex().flex_col().gap_2();
        let top = div().flex().gap_2().child(self.back(cx)).child(button("open2", "Open file…").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))));
        let b = match res {
            None => return pane.child(top).child("Analyzing…").into_any_element(),
            Some(Err(e)) => return pane.child(top).child(div().text_color(rgb(0xf7768e)).child(e.clone())).into_any_element(),
            Some(Ok(b)) => b,
        };
        let mut tabs = div().flex().flex_wrap().gap_1().py_1();
        for (t, label) in TABS {
            let (t, active) = (*t, *t == tab);
            tabs = tabs.child(
                button(format!("tab-{label}"), *label)
                    .when(active, |d| d.bg(rgb(0x3a4256)).text_color(rgb(0xffffff)))
                    .when(!active, |d| d.bg(rgb(0x1b1e25)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let View::Analysis(_, cur) = &mut this.view {
                            *cur = t;
                            cx.notify();
                        }
                    })),
            );
        }
        let body = match tab {
            Tab::Overview => self.tab_overview(b),
            Tab::Disasm => mono_block(capped(&b.report.disasm)).into_any_element(),
            Tab::Strings => mono_block(capped(&b.report.strings)).into_any_element(),
            Tab::Detect => self.tab_detect(b),
            Tab::Carve => self.tab_carve(b),
            Tab::Yara => self.tab_yara(b),
            Tab::Secrets => self.tab_secrets(b),
            Tab::Packets => self.tab_packets(b),
            Tab::Archive => self.tab_archive(b),
        };
        pane.child(top).child(div().text_lg().child(b.report.path.rsplit(['/', '\\']).next().unwrap_or("file").to_string())).child(tabs).child(body).into_any_element()
    }

    fn tab_overview(&self, b: &Bundle) -> AnyElement {
        let r = &b.report;
        let overview = vec![
            format!("Size      {} bytes", r.size),
            format!("Format    {}", r.format),
            format!("Arch      {}", if r.arch.is_empty() { "-" } else { &r.arch }),
            format!("Entry     {}", r.entry.map_or("-".into(), |e| format!("{e:#x}"))),
            format!("Entropy   {:.3} / 8", r.entropy),
            format!("MD5       {}", r.md5),
            format!("SHA-1     {}", r.sha1),
            format!("SHA-256   {}", r.sha256),
        ];
        let sections: Vec<String> = std::iter::once(format!("{:<24} {:>18} {:>12} {:>10} {:>8}", "name", "vaddr", "size", "offset", "entropy"))
            .chain(r.sections.iter().map(|s| format!("{:<24} {:>#18x} {:>#12x} {:>#10x} {:>8.3}", s.name, s.vaddr, s.size, s.offset, s.entropy)))
            .collect();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(mono_block(overview))
            .when(!r.notes.is_empty(), |d| d.child(div().text_sm().text_color(rgb(0xe0af68)).children(r.notes.iter().map(|n| div().child(format!("• {n}"))))))
            .child(heading(format!("Sections ({})", r.sections.len())))
            .child(mono_block(sections))
            .child(heading(format!("Libraries ({})", r.libraries.len())))
            .child(mono_block(capped(&r.libraries)))
            .child(heading(format!("Imports ({})", r.imports.len())))
            .child(mono_block(capped(&r.imports)))
            .child(heading(format!("Exports ({})", r.exports.len())))
            .child(mono_block(capped(&r.exports)))
            .child(heading("Hex (first 512 bytes)"))
            .child(mono_block(r.hex.clone()))
            .into_any_element()
    }

    fn tab_detect(&self, b: &Bundle) -> AnyElement {
        let d = &b.det;
        let packers = if d.packers.is_empty() { vec!["(no packer/compiler signatures matched)".into()] } else { d.packers.clone() };
        let checksec: Vec<String> = d.checksec.iter().map(|(k, v)| format!("{k:<22} {v}")).collect();
        let caps = if d.capabilities.is_empty() { vec!["(no capability tags)".into()] } else { d.capabilities.iter().map(|c| format!("• {c}")).collect() };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading("Packer / compiler / runtime (DIE-style)"))
            .child(mono_block(packers))
            .child(heading("Binary hardening (checksec)"))
            .child(mono_block(if checksec.is_empty() { vec!["(not an executable)".into()] } else { checksec }))
            .when_some(d.imphash.clone(), |el, h| el.child(heading("PE imphash")).child(mono_block(vec![h])))
            .child(heading("Capabilities (capa-style)"))
            .child(mono_block(caps))
            .into_any_element()
    }

    fn tab_carve(&self, b: &Bundle) -> AnyElement {
        let hits: Vec<String> = if b.carve.is_empty() {
            vec!["(no embedded file signatures found)".into()]
        } else {
            b.carve.iter().map(|h| format!("{:>#10x}  {}", h.offset, h.label)).collect()
        };
        let ramp = ['·', ':', '-', '=', '+', '*', '#', '%', '█'];
        let bars: Vec<String> = b
            .emap
            .iter()
            .take(MAX_ROWS)
            .map(|&(off, e)| {
                let n = ((e / 8.0) * 48.0).round() as usize;
                let ch = ramp[(((e / 8.0) * (ramp.len() - 1) as f64).round() as usize).min(ramp.len() - 1)];
                format!("{off:>#10x}  {} {:.2}", ch.to_string().repeat(n.max(1)), e)
            })
            .collect();
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(heading(format!("Embedded files (binwalk-style) — {}", b.carve.len())))
            .child(mono_block(hits))
            .child(heading("Entropy map (long/dense bar = packed or encrypted)"))
            .child(mono_block(bars))
            .into_any_element()
    }

    fn tab_yara(&self, b: &Bundle) -> AnyElement {
        if b.yara.is_empty() {
            return mono_block(vec!["No built-in YARA rules matched.".into()]).into_any_element();
        }
        let mut col = div().flex().flex_col().gap_2();
        for m in &b.yara {
            let mut lines = vec![format!("rule {}   // {}", m.rule, m.meta)];
            lines.extend(m.strings.iter().map(|(s, off)| format!("    {:>#10x}  {s}", off)));
            col = col.child(mono_block(lines));
        }
        col.into_any_element()
    }

    fn tab_secrets(&self, b: &Bundle) -> AnyElement {
        let lines: Vec<String> = if b.secrets.is_empty() {
            vec!["No hardcoded secrets or keys found.".into()]
        } else {
            std::iter::once(format!("{:<28} {:>10}  value", "kind", "offset"))
                .chain(b.secrets.iter().map(|f| format!("{:<28} {:>#10x}  {}", f.kind, f.offset, f.snippet)))
                .collect()
        };
        div().flex().flex_col().gap_2().child(heading(format!("Hardcoded secrets (Gitleaks-style) — {}", b.secrets.len()))).child(mono_block(lines)).into_any_element()
    }

    fn tab_packets(&self, b: &Bundle) -> AnyElement {
        match &b.pcap {
            None => mono_block(vec!["Not a pcap file. Open a .pcap capture to decode packets.".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(cap)) => {
                let pkts: Vec<String> = cap.packets.iter().take(MAX_ROWS).map(|p| format!("{:>6}  {}", p.no, p.summary)).collect();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading(format!("{} capture — {} packets", cap.link, cap.total)))
                    .child(heading(format!("Conversations ({})", cap.convs.len())))
                    .child(mono_block(capped(&cap.convs)))
                    .child(heading("Packets"))
                    .child(mono_block(pkts))
                    .into_any_element()
            }
        }
    }

    fn tab_archive(&self, b: &Bundle) -> AnyElement {
        match &b.archive {
            None => mono_block(vec!["Not a ZIP/APK/JAR. Open a .apk, .jar, .zip or OOXML file.".into()]).into_any_element(),
            Some(Err(e)) => mono_block(vec![e.clone()]).into_any_element(),
            Some(Ok(a)) => {
                let entries: Vec<String> = std::iter::once(format!("{:>12} {:>12}  {:<9} name", "comp", "uncomp", "method"))
                    .chain(a.entries.iter().take(MAX_ROWS).map(|e| format!("{:>12} {:>12}  {:<9} {}", e.comp_size, e.uncomp_size, e.method, e.name)))
                    .collect();
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(heading(format!("{} — {} entries", a.kind, a.total)))
                    .when(!a.notes.is_empty(), |d| d.child(div().text_sm().text_color(rgb(0xe0af68)).children(a.notes.iter().map(|n| div().child(format!("• {n}"))))))
                    .child(mono_block(entries))
                    .into_any_element()
            }
        }
    }

    fn render_crack(&self, cx: &mut Context<Self>) -> AnyElement {
        let algos = [crack::Algo::Md5, crack::Algo::Sha1, crack::Algo::Sha256, crack::Algo::Ntlm];
        let mut picker = div().flex().gap_1();
        for a in algos {
            let active = self.crack_algo == a;
            picker = picker.child(button(format!("algo-{}", a.name()), a.name()).when(active, |d| d.bg(rgb(0x3a4256)).text_color(rgb(0xffffff))).on_click(cx.listener(move |this, _, _, cx| {
                this.crack_algo = a;
                cx.notify();
            })));
        }
        let wordlist = self.file.as_ref().and_then(|p| p.file_name()).map_or("(built-in list only)".to_string(), |n| format!("built-in list + {}", n.to_string_lossy()));
        div()
            .id("crack")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().flex().gap_2().child(self.back(cx)).child(button("open4", "Load wordlist file…").on_click(cx.listener(|this, _, _, cx| this.open_file(cx)))).child(button("run-crack", "Crack (Enter)").bg(rgb(0x24402f)).on_click(cx.listener(|this, _, _, cx| this.start_crack(cx)))))
            .child(div().text_lg().child("Hash cracker (native)"))
            .child(heading("Algorithm"))
            .child(picker)
            .child(heading("Target hash — type or Ctrl+V, then Enter"))
            .child(mono_block(vec![format!("{}▏", self.crack_input)]))
            .when(!self.crack_input.trim().is_empty(), |d| {
                let ids = detect::identify_hash(self.crack_input.trim());
                d.child(div().text_xs().text_color(rgb(0x7aa2f7)).child(if ids.is_empty() { "hash type: unrecognised".to_string() } else { format!("looks like: {}", ids.join(", ")) }))
            })
            .child(heading(format!("Wordlist: {wordlist}")))
            .when_some(self.crack_out.clone(), |d, o| d.child(heading("Result")).child(mono_block(vec![o])))
            .child(div().text_xs().text_color(rgb(0x7f8796)).child("Dictionary first, then incremental brute (a-z0-9, ≤4 chars). For authorized testing only."))
            .into_any_element()
    }

    fn render_chef(&self, cx: &mut Context<Self>) -> AnyElement {
        let out = transforms::run(&self.recipe, self.chef_input.as_bytes());
        let (out_text, out_err) = match &out {
            Ok(b) => (String::from_utf8_lossy(b).into_owned(), None),
            Err(e) => (String::new(), Some(e.clone())),
        };
        let out_copy = out_text.clone();

        let ops: &[(Op, &str)] = &[
            (Op::FromBase64, "From Base64"),
            (Op::ToBase64, "To Base64"),
            (Op::FromHex, "From Hex"),
            (Op::ToHex, "To Hex"),
            (Op::FromBase32, "From Base32"),
            (Op::UrlDecode, "URL Decode"),
            (Op::Rot13, "ROT13"),
            (Op::XorByte(0x5a), "XOR 0x5a"),
            (Op::XorByte(0xff), "XOR 0xff"),
            (Op::Reverse, "Reverse"),
            (Op::GunzipInflate, "Gunzip"),
            (Op::ZlibInflate, "Zlib Inflate"),
            (Op::RawInflate, "Raw Inflate"),
            (Op::Md5, "MD5"),
            (Op::Sha1, "SHA-1"),
            (Op::Sha256, "SHA-256"),
        ];
        let mut palette = div().flex().flex_wrap().gap_1();
        for (op, label) in ops {
            let op = *op;
            palette = palette.child(button(format!("op-{label}"), *label).on_click(cx.listener(move |this, _, _, cx| {
                this.recipe.push(op);
                cx.notify();
            })));
        }

        let mut recipe = div().flex().flex_wrap().gap_1().items_center();
        if self.recipe.is_empty() {
            recipe = recipe.child(div().text_sm().text_color(rgb(0x7f8796)).child("Recipe empty — click operations above. Output updates live."));
        }
        for (i, op) in self.recipe.iter().enumerate() {
            recipe = recipe.child(button(format!("chip-{i}"), format!("{}  ✕", op.name())).bg(rgb(0x24402f)).on_click(cx.listener(move |this, _, _, cx| {
                this.recipe.remove(i);
                cx.notify();
            })));
        }

        let input_label = format!("Input ({} bytes) — type here, Ctrl+V to paste, or Open a file", self.chef_input.len());
        div()
            .id("chef")
            .flex_1()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(self.back(cx))
                    .child(button("open3", "Open file…").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))))
                    .child(button("clear-in", "Clear input").on_click(cx.listener(|this, _, _, cx| {
                        this.chef_input.clear();
                        cx.notify();
                    })))
                    .child(button("clear-recipe", "Clear recipe").on_click(cx.listener(|this, _, _, cx| {
                        this.recipe.clear();
                        cx.notify();
                    })))
                    .child(button("copy-out", "Copy output").on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(out_copy.clone())))),
            )
            .child(div().text_lg().child("CyberChef (native)"))
            .child(heading("Operations"))
            .child(palette)
            .child(heading("Recipe"))
            .child(recipe)
            .child(heading(input_label))
            .child(mono_block(self.chef_input.lines().take(40).map(|l| l.to_string()).chain(std::iter::once("▏".into()))))
            .child(heading("Output"))
            .when_some(out_err, |d, e| d.child(div().text_sm().text_color(rgb(0xf7768e)).child(e)))
            .child(mono_block(out_text.lines().take(MAX_ROWS).map(|l| l.to_string())))
            .child(heading("XOR brute-force (top single-byte keys, by printability)"))
            .child(mono_block(
                transforms::xor_bruteforce(self.chef_input.as_bytes(), 8).into_iter().map(|(k, score, preview)| format!("0x{k:02x}  {:.2}  {preview}", score)),
            ))
            .into_any_element()
    }
}

impl Render for Toolkit {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if !self.focus.is_focused(window) {
            self.focus.focus(window);
        }
        let (catalog, shown) = self.render_catalog(cx);
        let body = match &self.view {
            View::Catalog => catalog,
            View::Reverse(name, res) => self.render_reverse(name, res.as_ref(), cx),
            View::Analysis(res, tab) => self.render_analysis(res.as_ref(), *tab, cx),
            View::Chef => self.render_chef(cx),
            View::Crack => self.render_crack(cx),
        };
        let search = if self.query.is_empty() { "Type to filter · owner/repo ⏎ reverses".to_string() } else { format!("Filter: {}▏  ({shown})", self.query) };
        let file = self.file.as_ref().and_then(|p| p.file_name()).map_or("no file (drop one here)".into(), |n| n.to_string_lossy().to_string());

        div()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                if let Some(p) = paths.paths().first() {
                    this.set_file(p.clone(), cx);
                }
            }))
            .size_full()
            .flex()
            .bg(rgb(0x101216))
            .text_color(rgb(0xe5e7eb))
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.))
                    .overflow_hidden()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .px_4()
                            .py_3()
                            .border_b_1()
                            .border_color(rgb(0x262a33))
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(div().text_lg().flex_none().child("Reverse Toolkit"))
                            .child(button("open", "Open file… (Ctrl+O)").on_click(cx.listener(|this, _, _, cx| this.open_file(cx))))
                            .child(div().text_sm().text_color(rgb(0xa8adb8)).flex_none().child(file))
                            .child(div().flex_1().min_w(px(0.)).overflow_hidden().flex().justify_end().text_sm().text_color(rgb(0xa8adb8)).child(search)),
                    )
                    .when_some(self.status.clone(), |d, s| d.child(div().px_4().py_1().text_sm().bg(rgb(0x2a2414)).text_color(rgb(0xe0af68)).child(s)))
                    .child(body),
            )
    }
}

fn main() {
    let cats = parse_catalog(include_str!("../catalog.txt"));
    let arg = std::env::args_os().nth(1).map(PathBuf::from); // `reverse-toolkit <file>` opens straight into analysis
    Application::new().run(move |cx: &mut App| {
        cx.text_system()
            .add_fonts(vec![std::borrow::Cow::Borrowed(include_bytes!("../assets/fonts/NotoSansMono-Regular.ttf"))])
            .expect("bundled font");
        let bounds = Bounds::centered(None, size(px(1200.), px(800.)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions { title: Some("Reverse Toolkit".into()), ..Default::default() }),
                app_id: Some("reverse-toolkit".into()),
                ..Default::default()
            },
            |_, cx| {
                cx.new(|cx| {
                    let mut t = Toolkit::new(cats, cx);
                    if let Some(p) = arg {
                        t.set_file(p, cx);
                    }
                    t
                })
            },
        )
        .expect("failed to open window");
        cx.activate(true);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_complete_and_uses_gitreverse() {
        let cats = parse_catalog(include_str!("../catalog.txt"));
        assert_eq!(cats.len(), 15);
        let all: Vec<&Tool> = cats.iter().flat_map(|c| &c.tools).collect();
        assert_eq!(all.len(), 148);
        for t in &all {
            assert!(!t.name.is_empty());
            assert!(t.url.starts_with("https://gitreverse.com/"), "{}", t.url);
        }
        assert!(all.iter().any(|t| t.builtin.is_some()), "some tools should map to a native engine");
    }
}
