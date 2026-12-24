use ratatui::widgets::ListState;

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct AgentRow {
    pub id: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub transport: String,
    #[serde(default)]
    pub online: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Screen {
    Main,
    Attach {
        agent: String,
        mode: String,
        text: String,
    },
    Logs {
        agent: String,
        lines: Vec<String>,
    },
    Playbook {
        text: String,
    },
    Monitors {
        agent: String,
        monitors: Vec<MonitorRow>,
        encoder: String,
    },
    Text {
        title: String,
        lines: Vec<String>,
        scroll: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
pub struct MonitorRow {
    pub index: u64,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub width: u64,
    #[serde(default)]
    pub height: u64,
    #[serde(default)]
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputMode {
    Normal,
    Search(String),
    Command(String),
    TagFilter(String),
    Confirm(String),
    Palette(String),
    Help,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OutputEntry {
    pub agent: String,
    pub cmd: String,
    pub done: bool,
    pub exit_code: Option<i64>,
    pub text: String,
}

pub struct PtyTerm {
    parser: vt100::Parser,
    pub cols: u16,
    pub rows: u16,
}

impl std::fmt::Debug for PtyTerm {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PtyTerm")
            .field("cols", &self.cols)
            .field("rows", &self.rows)
            .finish()
    }
}

impl PtyTerm {
    const SCROLLBACK: usize = 2000;

    pub fn new(rows: u16, cols: u16) -> Self {
        Self {
            parser: vt100::Parser::new(rows, cols, Self::SCROLLBACK),
            cols,
            rows,
        }
    }

    pub fn process(&mut self, bytes: &[u8]) {
        self.parser.process(bytes);
    }

    pub fn resize(&mut self, rows: u16, cols: u16) {
        let rows = rows.max(1);
        let cols = cols.max(1);
        if rows != self.rows || cols != self.cols {
            self.rows = rows;
            self.cols = cols;
            self.parser.set_size(rows, cols);
        }
    }

    pub fn screen(&self) -> &vt100::Screen {
        self.parser.screen()
    }

    pub fn scroll(&mut self, delta: isize) {
        let current = self.parser.screen().scrollback() as isize;
        let next = (current + delta).max(0) as usize;
        self.parser.set_scrollback(next.min(Self::SCROLLBACK));
    }

    pub fn scroll_to_bottom(&mut self) {
        self.parser.set_scrollback(0);
    }
}

#[derive(Debug)]
pub struct App {
    pub agents: Vec<AgentRow>,
    pub visible: Vec<usize>,
    pub selected: Vec<String>,
    pub list_state: ListState,
    pub mode: InputMode,
    pub search: String,
    pub tag_filter: Option<String>,
    pub outputs: Vec<OutputEntry>,
    pub output_state: ListState,
    pub status: String,
    pub connected: bool,
    pub pending: Vec<(u64, String, String)>,
    pub show_splash: bool,
    pub splash_at: Option<std::time::Instant>,
    pub quit: bool,
    pub screen: Screen,
    pub attach_pending: Option<String>,
    pub screen_encoder: String,
    pub line_input: String,
    pub last_batch: Option<u64>,
    pub pty_in: Vec<u8>,
    pub pty_term: Option<PtyTerm>,
}

pub fn banner() -> Vec<&'static str> {
    vec![
        r#"  ███╗   ██╗   ██╗   ██╗   ██╗  ██╗"#,
        r#"  ████╗  ██║   ╚██╗ ██╔╝   ╚██╗██╔╝"#,
        r#"  ██╔██╗ ██║    ╚████╔╝     ╚███╔╝ "#,
        r#"  ██║╚██╗██║     ╚██╔╝      ██╔██╗ "#,
        r#"  ██║ ╚████║      ██║      ██╔╝ ██╗"#,
        r#"  ╚═╝  ╚═══╝      ╚═╝      ╚═╝  ╚═╝"#,
    ]
}

pub const TAGLINE: &str = "terminal fleet console";

impl App {
    pub fn new() -> Self {
        let mut list_state = ListState::default();
        list_state.select(Some(0));
        Self {
            agents: Vec::new(),
            visible: Vec::new(),
            selected: Vec::new(),
            list_state,
            mode: InputMode::Normal,
            search: String::new(),
            tag_filter: None,
            outputs: Vec::new(),
            output_state: ListState::default(),
            status: "connecting…".to_string(),
            connected: false,
            pending: Vec::new(),
            show_splash: true,
            splash_at: None,
            quit: false,
            screen: Screen::Main,
            attach_pending: None,
            screen_encoder: String::new(),
            line_input: String::new(),
            last_batch: None,
            pty_in: Vec::new(),
            pty_term: None,
        }
    }

    pub fn set_agents(&mut self, mut agents: Vec<AgentRow>) {
        agents.sort_by(|a, b| a.id.cmp(&b.id));
        self.agents = agents;
        let ids: std::collections::HashSet<&str> =
            self.agents.iter().map(|a| a.id.as_str()).collect();
        self.selected.retain(|id| ids.contains(id.as_str()));
        self.recompute_visible();
    }

    pub fn recompute_visible(&mut self) {
        let needle = self.search.to_lowercase();
        self.visible = self
            .agents
            .iter()
            .enumerate()
            .filter(|(_, a)| {
                let tag_ok = self
                    .tag_filter
                    .as_ref()
                    .map(|t| a.tags.iter().any(|x| x == t))
                    .unwrap_or(true);
                let hay =
                    format!("{} {} {} {}", a.id, a.host, a.user, a.tags.join(" ")).to_lowercase();
                let search_ok = needle.is_empty() || hay.contains(&needle);
                tag_ok && search_ok
            })
            .map(|(i, _)| i)
            .collect();
        if self.visible.is_empty() {
            self.list_state.select(None);
        } else {
            let current = self.list_state.selected().unwrap_or(0);
            self.list_state
                .select(Some(current.min(self.visible.len() - 1)));
        }
    }

    pub fn current_agent(&self) -> Option<&AgentRow> {
        let idx = self.list_state.selected()?;
        let agent_idx = *self.visible.get(idx)?;
        self.agents.get(agent_idx)
    }

    pub fn move_cursor(&mut self, delta: isize) {
        if self.visible.is_empty() {
            return;
        }
        let len = self.visible.len() as isize;
        let current = self.list_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, len - 1);
        self.list_state.select(Some(next as usize));
    }

    pub fn palette_targets(&self) -> Vec<String> {
        self.target_ids()
    }

    pub fn toggle_select_current(&mut self) {
        if let Some(agent) = self.current_agent() {
            let id = agent.id.clone();
            if let Some(pos) = self.selected.iter().position(|x| x == &id) {
                self.selected.remove(pos);
            } else {
                self.selected.push(id);
            }
        }
    }

    pub fn target_ids(&self) -> Vec<String> {
        if !self.selected.is_empty() {
            self.selected.clone()
        } else {
            self.current_agent()
                .map(|a| vec![a.id.clone()])
                .unwrap_or_default()
        }
    }

    pub fn submit_search(&mut self) {
        if let InputMode::Search(text) = std::mem::replace(&mut self.mode, InputMode::Normal) {
            self.search = text;
            self.recompute_visible();
        }
    }

    pub fn submit_command(&mut self) -> Option<(String, Vec<String>)> {
        let InputMode::Command(text) = std::mem::replace(&mut self.mode, InputMode::Normal) else {
            return None;
        };
        let cmd = text.trim().to_string();
        if cmd.is_empty() {
            return None;
        }
        let targets = self.target_ids();
        Some((cmd, targets))
    }

    pub fn open_term(&mut self) {
        self.pty_term = Some(PtyTerm::new(30, 120));
    }

    pub fn push_pty(&mut self, bytes: &[u8]) {
        if let Some(term) = &mut self.pty_term {
            term.process(bytes);
            return;
        }
        let Screen::Attach { text, .. } = &mut self.screen else {
            return;
        };
        for ch in String::from_utf8_lossy(bytes).chars() {
            match ch {
                '\r' => {}
                '\u{8}' => {
                    text.pop();
                }
                '\u{7}' => {}
                c if c.is_control() && c != '\n' && c != '\u{1b}' => {}
                c => text.push(c),
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            if c != '\u{1b}' {
                out.push(c);
                continue;
            }
            match chars.peek().copied() {
                Some('[') => {
                    chars.next();
                    while let Some(n) = chars.next() {
                        if ('@'..='~').contains(&n) {
                            break;
                        }
                    }
                }
                Some(']') => {
                    chars.next();
                    while let Some(n) = chars.next() {
                        if n == '\u{7}' || n == '\u{1b}' {
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => break,
            }
        }
        *text = out;
        if text.len() > 200_000 {
            let cut = text.len() - 200_000;
            let cut = text
                .char_indices()
                .map(|(i, _)| i)
                .find(|i| *i >= cut)
                .unwrap_or(cut);
            text.drain(..cut);
        }
    }

    pub fn record_output(
        &mut self,
        agent: String,
        cmd: String,
        text: String,
        exit_code: Option<i64>,
        done: bool,
    ) {
        if let Some(pos) = self
            .outputs
            .iter()
            .position(|o| o.agent == agent && !o.done && o.cmd == cmd)
        {
            self.outputs[pos].text = text;
            self.outputs[pos].exit_code = exit_code;
            self.outputs[pos].done = done;
        } else if let Some(pos) = self
            .outputs
            .iter()
            .position(|o| o.agent == agent && !o.done)
        {
            self.outputs[pos].cmd = cmd;
            self.outputs[pos].text = text;
            self.outputs[pos].exit_code = exit_code;
            self.outputs[pos].done = done;
        } else {
            self.outputs.push(OutputEntry {
                agent,
                cmd,
                done,
                exit_code,
                text,
            });
            self.output_state.select(Some(self.outputs.len() - 1));
        }
    }
}

impl Default for App {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Vec<AgentRow> {
        vec![
            AgentRow {
                id: "pi-1".into(),
                host: "192.168.10.121".into(),
                user: "pi".into(),
                tags: vec!["lab".into(), "pi5".into()],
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
            AgentRow {
                id: "win-1".into(),
                host: "192.168.10.50".into(),
                user: "ahmet".into(),
                tags: vec!["desktop".into()],
                transport: "ws".into(),
                online: false,
            },
        ]
    }

    #[test]
    fn agents_sorted_and_visible() {
        let mut app = App::new();
        app.set_agents(sample());
        assert_eq!(app.agents[0].id, "pi-1");
        assert_eq!(app.visible.len(), 3);
    }

    #[test]
    fn search_filters_and_reselects() {
        let mut app = App::new();
        app.set_agents(sample());
        app.mode = InputMode::Search("win".into());
        app.submit_search();
        assert_eq!(app.visible.len(), 1);
        assert_eq!(app.current_agent().unwrap().id, "win-1");
    }

    #[test]
    fn tag_filter_narrows() {
        let mut app = App::new();
        app.set_agents(sample());
        app.tag_filter = Some("lab".into());
        app.recompute_visible();
        assert_eq!(app.visible.len(), 2);
    }

    #[test]
    fn multi_select_targets() {
        let mut app = App::new();
        app.set_agents(sample());
        app.toggle_select_current();
        app.move_cursor(1);
        app.toggle_select_current();
        assert_eq!(
            app.target_ids(),
            vec!["pi-1".to_string(), "pi-2".to_string()]
        );
    }

    #[test]
    fn no_selection_falls_back_to_cursor() {
        let mut app = App::new();
        app.set_agents(sample());
        app.move_cursor(2);
        assert_eq!(app.target_ids(), vec!["win-1".to_string()]);
    }

    #[test]
    fn command_submit_uses_targets() {
        let mut app = App::new();
        app.set_agents(sample());
        app.toggle_select_current();
        app.mode = InputMode::Command("uptime".into());
        let (cmd, targets) = app.submit_command().unwrap();
        assert_eq!(cmd, "uptime");
        assert_eq!(targets, vec!["pi-1".to_string()]);
    }
}
