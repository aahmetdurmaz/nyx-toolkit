use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, Paragraph, Wrap};
use ratatui::Frame;

use crate::app::{banner, App, InputMode, Screen, TAGLINE};

const ACCENT: Color = Color::Rgb(0, 229, 255);
const DIM: Color = Color::Rgb(110, 120, 140);
const OK: Color = Color::Rgb(80, 220, 120);
const OFF: Color = Color::Rgb(230, 100, 100);
const WARN: Color = Color::Rgb(255, 190, 60);

pub fn draw(frame: &mut Frame, app: &mut App) {
    if app.show_splash {
        draw_splash(frame);
        return;
    }
    match &app.screen {
        Screen::Attach { .. } => return draw_attach(frame, app),
        Screen::Logs { .. } => return draw_logs(frame, app),
        Screen::Playbook { .. } => return draw_playbook(frame, app),
        Screen::Monitors { .. } => return draw_monitors(frame, app),
        Screen::Text { .. } => return draw_text(frame, app),
        Screen::Main => {}
    }
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
            Constraint::Min(5),
            Constraint::Length(1),
        ])
        .split(area);

    draw_top(frame, chunks[0], app);
    draw_agents(frame, chunks[1], app);
    draw_filter(frame, chunks[2], app);
    draw_output(frame, chunks[3], app);
    draw_status(frame, chunks[4], app);

    if let InputMode::Help = app.mode {
        draw_help(frame, area);
    }
}

fn draw_text(frame: &mut Frame, app: &App) {
    let Screen::Text { title, lines, scroll } = &app.screen else {
        return;
    };
    let area = frame.area();
    let visible = area.height.saturating_sub(3) as usize;
    let max_scroll = lines.len().saturating_sub(visible);
    let scroll = (*scroll).min(max_scroll);
    let body: Vec<Line> = lines
        .iter()
        .skip(scroll)
        .take(visible)
        .map(|l| Line::from(Span::raw(l.as_str())))
        .collect();
    let title = format!(" {title}  (j/k scroll, q/Esc close) ");
    frame.render_widget(
        Paragraph::new(body).block(Block::default().borders(Borders::ALL).title(title)),
        area,
    );
}

fn draw_splash(frame: &mut Frame) {
    let area = frame.area();
    let mut lines: Vec<Line> = Vec::new();
    lines.push(Line::from(""));
    let width = banner()
        .iter()
        .map(|l| l.chars().count())
        .max()
        .unwrap_or(0) as u16;
    for l in banner() {
        lines.push(Line::from(Span::styled(
            l,
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )));
    }
    lines.push(Line::from(""));
    let rule = "─".repeat(width.saturating_sub(4) as usize);
    lines.push(Line::from(Span::styled(
        format!(" {rule} "),
        Style::default().fg(Color::Rgb(40, 90, 120)),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        format!("  {TAGLINE}  "),
        Style::default().fg(DIM),
    )));
    lines.push(Line::from(""));
    lines.push(Line::from(Span::styled(
        "  connecting…",
        Style::default().fg(WARN),
    )));
    let height = lines.len() as u16 + 2;
    let paragraph = Paragraph::new(lines).alignment(Alignment::Center);
    frame.render_widget(paragraph, center_rect(area, width + 6, height));
}

fn center_rect(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width);
    let h = height.min(area.height);
    Rect {
        x: area.x + (area.width.saturating_sub(w)) / 2,
        y: area.y + (area.height.saturating_sub(h)) / 2,
        width: w,
        height: h,
    }
}

fn draw_top(frame: &mut Frame, area: Rect, app: &App) {
    let conn = if app.connected {
        Span::styled("● connected", Style::default().fg(OK))
    } else {
        Span::styled("○ disconnected", Style::default().fg(OFF))
    };
    let line = Line::from(vec![
        Span::styled(
            " NYX ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw("  "),
        conn,
        Span::raw("   "),
        Span::styled(
            format!("{} agents", app.agents.len()),
            Style::default().fg(DIM),
        ),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_agents(frame: &mut Frame, area: Rect, app: &mut App) {
    let items: Vec<ListItem> = app
        .visible
        .iter()
        .filter_map(|&idx| app.agents.get(idx))
        .map(|a| {
            let marked = app.selected.iter().any(|x| x == &a.id);
            let check = if marked {
                Span::styled("[x] ", Style::default().fg(ACCENT))
            } else {
                Span::raw("[ ] ")
            };
            let dot = if a.online {
                Span::styled("● ", Style::default().fg(OK))
            } else {
                Span::styled("○ ", Style::default().fg(OFF))
            };
            let id = Span::styled(
                format!("{:<14}", a.id),
                Style::default().add_modifier(Modifier::BOLD),
            );
            let host = Span::styled(format!("{:<18}", a.host), Style::default().fg(DIM));
            let transport = Span::styled(format!("{:<6}", a.transport), Style::default().fg(WARN));
            let tags = Span::styled(
                format!("[{}]", a.tags.join(",")),
                Style::default().fg(ACCENT),
            );
            ListItem::new(Line::from(vec![
                check,
                dot,
                id,
                Span::raw(" "),
                host,
                Span::raw(" "),
                transport,
                Span::raw(" "),
                tags,
            ]))
        })
        .collect();
    let title = format!(" agents ({}/{}) ", app.visible.len(), app.agents.len());
    let list = List::new(items)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(
            Style::default()
                .bg(Color::Rgb(30, 40, 60))
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("> ");
    frame.render_stateful_widget(list, area, &mut app.list_state);
}

fn draw_filter(frame: &mut Frame, area: Rect, app: &App) {
    let line = match &app.mode {
        InputMode::Search(text) => Line::from(vec![
            Span::styled(" /", Style::default().fg(ACCENT)),
            Span::raw(text.clone()),
            Span::styled("_", Style::default().fg(ACCENT)),
        ]),
        InputMode::Command(text) => Line::from(vec![
            Span::styled(
                format!(" run on [{}]: ", app.target_ids().join(",")),
                Style::default().fg(ACCENT),
            ),
            Span::raw(text.clone()),
            Span::styled("_", Style::default().fg(ACCENT)),
        ]),
        InputMode::Palette(text) => Line::from(vec![
            Span::styled(
                format!(" : ({} target) ", app.target_ids().join(",")),
                Style::default().fg(ACCENT),
            ),
            Span::raw(text.clone()),
            Span::styled("_", Style::default().fg(ACCENT)),
        ]),
        InputMode::Confirm(text) => Line::from(Span::styled(
            format!(" {text} — y to confirm, Esc to cancel"),
            Style::default().fg(WARN),
        )),
        InputMode::TagFilter(text) => Line::from(vec![
            Span::styled(" tag: ", Style::default().fg(ACCENT)),
            Span::raw(text.clone()),
            Span::styled("_", Style::default().fg(ACCENT)),
        ]),
        _ => {
            let search = if app.search.is_empty() {
                "press / to search".to_string()
            } else {
                format!("/{}", app.search)
            };
            let tag = app
                .tag_filter
                .as_ref()
                .map(|t| format!("  tag:{t}"))
                .unwrap_or_default();
            Line::from(Span::styled(
                format!("{search}{tag}"),
                Style::default().fg(DIM),
            ))
        }
    };
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_output(frame: &mut Frame, area: Rect, app: &mut App) {
    let items: Vec<ListItem> = app
        .outputs
        .iter()
        .rev()
        .map(|o| {
            let head = if o.done {
                let code = o
                    .exit_code
                    .map(|c| c.to_string())
                    .unwrap_or_else(|| "-".into());
                let color = if o.exit_code == Some(0) { OK } else { OFF };
                Line::from(vec![
                    Span::styled(
                        format!("{} ", o.agent),
                        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("$ {}", o.cmd), Style::default().fg(DIM)),
                    Span::styled(format!("  [exit={code}]"), Style::default().fg(color)),
                ])
            } else {
                Line::from(vec![
                    Span::styled(
                        format!("{} ", o.agent),
                        Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!("$ {} ", o.cmd), Style::default().fg(DIM)),
                    Span::styled("…running", Style::default().fg(WARN)),
                ])
            };
            let mut lines = vec![head];
            for l in o.text.lines().take(20) {
                lines.push(Line::from(Span::raw(format!("  {l}"))));
            }
            ListItem::new(lines)
        })
        .collect();
    let list = List::new(items).block(Block::default().borders(Borders::ALL).title(" output "));
    frame.render_widget(list, area);
}

fn vt_color(color: vt100::Color) -> Option<Color> {
    match color {
        vt100::Color::Default => None,
        vt100::Color::Idx(idx) => Some(Color::Indexed(idx)),
        vt100::Color::Rgb(r, g, b) => Some(Color::Rgb(r, g, b)),
    }
}

fn cell_style(cell: &vt100::Cell) -> Style {
    let mut fg = vt_color(cell.fgcolor());
    let mut bg = vt_color(cell.bgcolor());
    if cell.inverse() {
        let new_bg = fg.or(Some(Color::Indexed(15)));
        let new_fg = bg.or(Some(Color::Indexed(0)));
        fg = new_fg;
        bg = new_bg;
    }
    let mut style = Style::default();
    if let Some(fg) = fg {
        style = style.fg(fg);
    }
    if let Some(bg) = bg {
        style = style.bg(bg);
    }
    if cell.bold() {
        style = style.add_modifier(Modifier::BOLD);
    }
    if cell.italic() {
        style = style.add_modifier(Modifier::ITALIC);
    }
    if cell.underline() {
        style = style.add_modifier(Modifier::UNDERLINED);
    }
    style
}

fn draw_attach(frame: &mut Frame, app: &mut App) {
    let Screen::Attach { agent, mode, text, .. } = &app.screen else {
        return;
    };
    let agent = agent.clone();
    let mode = mode.clone();
    let line_mode = mode.eq_ignore_ascii_case("line");
    let line_text = text.clone();
    let area = frame.area();
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(3),
            Constraint::Length(1),
        ])
        .split(area);
    let hint = if line_mode {
        "   Esc detach"
    } else {
        "   Ctrl+] detach   Shift+PgUp/PgDn scroll"
    };
    let title = Line::from(vec![
        Span::styled(
            " ATTACH ",
            Style::default()
                .fg(Color::Black)
                .bg(ACCENT)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!(" {agent}  ")),
        Span::styled(format!("[{mode}]"), Style::default().fg(WARN)),
        Span::styled(hint, Style::default().fg(DIM)),
    ]);
    frame.render_widget(Paragraph::new(title), chunks[0]);
    let block = Block::default().borders(Borders::ALL).title(" terminal ");
    let inner = block.inner(chunks[1]);
    if line_mode {
        let visible_lines = inner.height as usize;
        let mut lines: Vec<String> = line_text.lines().map(str::to_string).collect();
        lines.push(format!("> {}", app.line_input));
        let start = lines.len().saturating_sub(visible_lines);
        let body: Vec<Line> = lines[start..].iter().map(|l| Line::from(l.as_str())).collect();
        frame.render_widget(Paragraph::new(body).block(block), chunks[1]);
    } else if let Some(term) = app.pty_term.as_mut() {
        term.resize(inner.height, inner.width);
        let scrolled = term.screen().scrollback() > 0;
        let cursor = term.screen().cursor_position();
        let cursor_hidden = term.screen().hide_cursor();
        let mut rows: Vec<Line> = Vec::with_capacity(inner.height as usize);
        for row in 0..inner.height {
            let mut spans: Vec<Span<'static>> = Vec::with_capacity(inner.width as usize);
            for col in 0..inner.width {
                let Some(cell) = term.screen().cell(row, col) else {
                    spans.push(Span::raw(" "));
                    continue;
                };
                if cell.is_wide_continuation() {
                    continue;
                }
                let contents = cell.contents();
                let symbol = if contents.is_empty() {
                    " ".to_string()
                } else {
                    contents
                };
                spans.push(Span::styled(symbol, cell_style(cell)));
            }
            rows.push(Line::from(spans));
        }
        frame.render_widget(Paragraph::new(rows).block(block), chunks[1]);
        if !scrolled && !cursor_hidden && cursor.0 < inner.height && cursor.1 < inner.width {
            frame.set_cursor_position((inner.x + cursor.1, inner.y + cursor.0));
        }
    } else {
        frame.render_widget(Paragraph::new("").block(block), chunks[1]);
    }
    let footer = if line_mode {
        " line mode: each Enter runs one command; type exit or /detach to leave"
    } else {
        " keys go straight to the agent's shell; type `exit` or press Ctrl+] to detach"
    };
    frame.render_widget(
        Paragraph::new(Span::styled(footer, Style::default().fg(DIM))),
        chunks[2],
    );
}

fn draw_logs(frame: &mut Frame, app: &App) {
    let Screen::Logs { agent, lines } = &app.screen else {
        return;
    };
    let text: Vec<Line> = lines
        .iter()
        .map(|l| Line::from(Span::raw(l.as_str())))
        .collect();
    let title = format!(" logs: {agent}  (any key to close) ");
    frame.render_widget(
        Paragraph::new(text)
            .block(Block::default().borders(Borders::ALL).title(title))
            .wrap(Wrap { trim: false }),
        frame.area(),
    );
}

fn draw_playbook(frame: &mut Frame, app: &App) {
    let Screen::Playbook { text } = &app.screen else {
        return;
    };
    let lines: Vec<Line> = text.lines().map(|l| Line::from(Span::raw(l))).collect();
    frame.render_widget(
        Paragraph::new(lines)
            .block(
                Block::default()
                    .borders(Borders::ALL)
                    .title(" playbook  (any key to close) "),
            )
            .wrap(Wrap { trim: false }),
        frame.area(),
    );
}

fn draw_monitors(frame: &mut Frame, app: &App) {
    let Screen::Monitors {
        agent,
        monitors,
        encoder,
    } = &app.screen
    else {
        return;
    };
    let encoder_label = if encoder.is_empty() {
        "x264 (ffmpeg, fast)"
    } else {
        encoder.as_str()
    };
    let mut lines = vec![Line::from(Span::styled(
        format!(" pick a display of {agent} to view: 1-9 one, a all, e encoder [{encoder_label}], Esc cancels "),
        Style::default().fg(ACCENT),
    ))];
    for (i, m) in monitors.iter().enumerate() {
        let primary = if m.primary { " *primary" } else { "" };
        lines.push(Line::from(format!(
            "  {}  #{}  {}  {}x{}{}",
            i + 1,
            m.index,
            m.name,
            m.width,
            m.height,
            primary
        )));
    }
    if monitors.is_empty() {
        lines.push(Line::from(Span::styled(
            "  (no monitors reported)",
            Style::default().fg(DIM),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines).block(Block::default().borders(Borders::ALL).title(" monitors ")),
        frame.area(),
    );
}

fn draw_status(frame: &mut Frame, area: Rect, app: &App) {
    let hint = match &app.mode {
        InputMode::Search(_) => "Enter: apply  Esc: cancel",
        InputMode::Command(_) => "Enter: run  Esc: cancel",
        InputMode::Palette(_) => "Enter: run  Esc: cancel  ?: help",
        InputMode::TagFilter(_) => "Enter: apply  Esc: cancel",
        InputMode::Confirm(_) => "y: confirm  Esc/n: cancel",
        InputMode::Help => "any key: close",
        InputMode::Normal => "Space: select  c: cmd  :: palette  a: attach  l: logs  p: playbook  s: screen  u: uninstall  v: revoke  x: reset  /: search  ?: help  q: quit",
    };
    let line = Line::from(vec![
        Span::styled(format!(" {} ", app.status), Style::default().fg(ACCENT)),
        Span::styled(format!("  {hint}"), Style::default().fg(DIM)),
    ]);
    frame.render_widget(Paragraph::new(line), area);
}

fn draw_help(frame: &mut Frame, area: Rect) {
    let text = vec![
        Line::from(Span::styled(
            "Keybindings",
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )),
        Line::from(""),
        Line::from("  ↑/↓  j/k      move cursor"),
        Line::from("  Space         toggle select agent (multi-select)"),
        Line::from("  Esc           clear selection"),
        Line::from("  c             send command to selected (or cursor) agents"),
        Line::from("  :             command palette (provision, download, enroll, topics, ...)"),
        Line::from("  /             vim-style search/filter agents"),
        Line::from("  n / N         next / previous match"),
        Line::from("  t             filter by tag"),
        Line::from("  r             refresh agent list"),
        Line::from("  a / Enter     attach: live shell (PTY) or line mode on cursor agent"),
        Line::from("  l             show cursor agent's logs"),
        Line::from("  p             run a playbook YAML on selected agents"),
        Line::from("  s             open native screen viewer (nyx-view), pick a monitor"),
        Line::from("  u             uninstall agent (confirm with y)"),
        Line::from("  v             revoke agent identity (confirm with y)"),
        Line::from("  x             reset agent session/PTY (confirm with y)"),
        Line::from("  ?             this help"),
        Line::from("  q             quit"),
    ];
    let rect = center_rect(area, 56, text.len() as u16 + 4);
    frame.render_widget(Clear, rect);
    let paragraph = Paragraph::new(text)
        .block(Block::default().borders(Borders::ALL).title(" help "))
        .wrap(Wrap { trim: false });
    frame.render_widget(paragraph, rect);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AgentRow;
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;

    fn render(app: &mut App, w: u16, h: u16) -> String {
        let backend = TestBackend::new(w, h);
        let mut terminal = Terminal::new(backend).unwrap();
        terminal.draw(|f| draw(f, app)).unwrap();
        let buffer = terminal.backend().buffer().clone();
        let mut out = String::new();
        for y in 0..h {
            for x in 0..w {
                out.push_str(buffer[(x, y)].symbol());
            }
            out.push('\n');
        }
        out
    }

    fn sample_app() -> App {
        let mut app = App::new();
        app.show_splash = false;
        app.set_agents(vec![
            AgentRow {
                id: "pi-1".into(),
                host: "192.168.10.121".into(),
                user: "pi".into(),
                tags: vec!["lab".into()],
                transport: "tcp".into(),
                online: true,
            },
            AgentRow {
                id: "pi-2".into(),
                host: "192.168.10.122".into(),
                user: "pi".into(),
                tags: vec!["lab".into()],
                transport: "tcp".into(),
                online: true,
            },
        ]);
        app
    }

    #[test]
    fn splash_shows_nyx_banner() {
        let mut app = App::new();
        let out = render(&mut app, 60, 20);
        assert!(out.contains("███╗   ██╗"), "banner missing:\n{out}");
        assert!(out.contains("terminal fleet console"));
    }

    #[test]
    fn agent_list_renders_and_marks_selection() {
        let mut app = sample_app();
        app.toggle_select_current();
        let out = render(&mut app, 90, 20);
        assert!(out.contains("pi-1"));
        assert!(out.contains("pi-2"));
        assert!(out.contains("[x]"), "selection marker missing:\n{out}");
        assert!(out.contains("agents (2/2)"));
    }

    #[test]
    fn search_narrows_rendered_list() {
        let mut app = sample_app();
        app.search = "pi-2".into();
        app.recompute_visible();
        app.mode = InputMode::Normal;
        let out = render(&mut app, 90, 20);
        assert!(out.contains("agents (1/2)"));
    }

    #[test]
    fn command_prompt_shows_targets() {
        let mut app = sample_app();
        app.toggle_select_current();
        app.mode = InputMode::Command("uptime".into());
        let out = render(&mut app, 90, 20);
        assert!(out.contains("run on [pi-1]: uptime"));
    }

    #[test]
    fn output_pane_shows_result() {
        let mut app = sample_app();
        app.record_output(
            "pi-1".into(),
            "uptime".into(),
            "up 3 days".into(),
            Some(0),
            true,
        );
        let out = render(&mut app, 90, 30);
        assert!(out.contains("[exit=0]"));
        assert!(out.contains("up 3 days"));
    }

    #[test]
    fn attach_screen_renders_pty_output() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Attach {
            agent: "pi-1".into(),
            mode: "pty".into(),
            text: String::new(),
        };
        app.open_term();
        app.push_pty(b"\x1b[32mpi@raspberrypi\x1b[0m:~ $ uptime\r\nup 3 days\r\n");
        let out = render(&mut app, 90, 20);
        assert!(out.contains("ATTACH"));
        assert!(out.contains("pi-1"));
        assert!(out.contains("up 3 days"), "pty text missing:\n{out}");
        assert!(!out.contains("[32m"), "ansi not stripped:\n{out}");
        assert!(out.contains("uptime"), "same-line cursor return lost:\n{out}");
    }

    #[test]
    fn attach_screen_honors_carriage_return_and_cursor_moves() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Attach {
            agent: "pi-1".into(),
            mode: "pty".into(),
            text: String::new(),
        };
        app.open_term();
        // A progress bar that redraws in place via carriage return.
        app.push_pty(b"Progress: [ 10%]\rProgress: [ 50%]\rProgress: [100%]\r\n");
        let out = render(&mut app, 90, 20);
        assert!(out.contains("Progress: [100%]"), "progress bar not overwritten:\n{out}");
        assert!(!out.contains("Progress: [ 10%]"), "stale progress bar kept:\n{out}");
        // A screen-clear + home, as apt/dpkg/ssh full-screen output does.
        app.push_pty(b"\x1b[2J\x1b[Hsixfab done\r\n");
        let out = render(&mut app, 90, 20);
        assert!(!out.contains("Progress:"), "screen clear ignored:\n{out}");
        assert!(out.contains("sixfab done"), "clear+home lost:\n{out}");
        // Cursor positioning on a later row / column.
        app.push_pty(b"\x1b[5;10Hmoved");
        let out = render(&mut app, 90, 20);
        assert!(out.contains("moved"), "cursor move lost:\n{out}");
    }

    #[test]
    fn logs_and_playbook_screens_render() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Logs {
            agent: "pi-1".into(),
            lines: vec!["hello log".into()],
        };
        assert!(render(&mut app, 80, 15).contains("hello log"));
        app.screen = crate::app::Screen::Playbook {
            text: "pi-1 ok".into(),
        };
        assert!(render(&mut app, 80, 15).contains("pi-1 ok"));
    }

    #[test]
    fn monitors_screen_renders() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Monitors {
            agent: "pi-1".into(),
            monitors: vec![
                crate::app::MonitorRow {
                    index: 0,
                    name: "display 0".into(),
                    width: 1920,
                    height: 1080,
                    primary: true,
                },
                crate::app::MonitorRow {
                    index: 1,
                    name: "display 1".into(),
                    width: 1080,
                    height: 1920,
                    primary: false,
                },
            ],
            encoder: "native".into(),
        };
        let out = render(&mut app, 90, 20);
        assert!(out.contains("display 0"));
        assert!(out.contains("1920x1080"));
        assert!(out.contains("display 1"));
    }

    #[test]
    fn confirm_prompt_renders() {
        let mut app = sample_app();
        app.mode = InputMode::Confirm("uninstall pi-1".into());
        let out = render(&mut app, 90, 20);
        assert!(out.contains("uninstall pi-1"));
    }

    #[test]
    fn palette_prompt_renders() {
        let mut app = sample_app();
        app.toggle_select_current();
        app.mode = InputMode::Palette("provision ws".into());
        let out = render(&mut app, 90, 20);
        assert!(out.contains(": (pi-1 target)"), "palette prompt missing:\n{out}");
        assert!(out.contains("provision ws"), "palette text missing:\n{out}");
    }

    #[test]
    fn text_screen_scrolls_and_closes() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Text {
            title: "batch summary".into(),
            lines: vec!["line zero".into(), "line one".into()],
            scroll: 0,
        };
        let out = render(&mut app, 80, 10);
        assert!(out.contains("batch summary"));
        assert!(out.contains("line zero"));
    }

    #[test]
    fn attach_line_mode_shows_input_and_footer() {
        let mut app = sample_app();
        app.screen = crate::app::Screen::Attach {
            agent: "pi-1".into(),
            mode: "line".into(),
            text: "hello".into(),
        };
        app.line_input = "uptime".into();
        let out = render(&mut app, 90, 12);
        assert!(out.contains("[line]"), "line badge missing:\n{out}");
        assert!(out.contains("> uptime"), "line input missing:\n{out}");
        assert!(out.contains("line mode"), "line footer missing:\n{out}");
        assert!(out.contains("Esc detach"), "line detach hint missing:\n{out}");
    }

    #[test]
    fn help_overlay_lists_keys() {
        let mut app = sample_app();
        app.mode = InputMode::Help;
        let out = render(&mut app, 90, 30);
        assert!(out.contains("Keybindings"));
        assert!(out.contains("vim-style search"));
        assert!(out.contains("command palette"));
    }
}
