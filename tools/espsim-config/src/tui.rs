//! Interactive terminal configurator built with `ratatui` and `crossterm`.
//!
//! SPDX-License-Identifier: GPL-3.0-or-later

use std::io;
use std::path::Path;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use crossterm::execute;
use crossterm::terminal::{
    disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen,
};
use espsim_core::capabilities::Chip;
use ratatui::layout::{Constraint, Direction, Layout};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Gauge, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::{Frame, Terminal};

use crate::budget::{self, BudgetStatus};
use crate::codegen;
use crate::config::SimConfig;

#[derive(Clone, Copy)]
enum Field {
    Chip,
    Dash,
    Omnipod5,
    Ypsopump,
    Medtrum,
    Tandem,
    Dexcom,
    VirtualPerson,
    CaresensAir,
    Display,
    UsbControl,
    DisplaySda,
    DisplayScl,
    LogKb,
    TandemHistory,
    MedtrumModel,
    Tz,
    ApSsidPrefix,
    ApPassword,
    WifiTimeout,
}

const FIELDS: &[(Option<&str>, Field, &str)] = &[
    (Some("Target Board"), Field::Chip, "Chip"),
    (Some("Pumps"), Field::Dash, "Omnipod DASH"),
    (None, Field::Omnipod5, "Omnipod 5"),
    (None, Field::Ypsopump, "YpsoPump"),
    (None, Field::Medtrum, "Medtrum Nano"),
    (None, Field::Tandem, "Tandem Mobi"),
    (Some("CGMs"), Field::Dexcom, "Dexcom G6/G7"),
    (None, Field::VirtualPerson, "Virtual person glucose"),
    (None, Field::CaresensAir, "CareSens Air"),
    (Some("Features"), Field::Display, "SSD1306 72x40 OLED"),
    (None, Field::UsbControl, "USB JSON-Lines bridge"),
    (Some("Board Settings"), Field::DisplaySda, "OLED SDA GPIO"),
    (None, Field::DisplayScl, "OLED SCL GPIO"),
    (None, Field::LogKb, "Log ring (KB)"),
    (None, Field::TandemHistory, "Tandem history records"),
    (None, Field::MedtrumModel, "Default Medtrum model"),
    (None, Field::Tz, "POSIX TZ"),
    (None, Field::ApSsidPrefix, "AP SSID prefix"),
    (None, Field::ApPassword, "AP password"),
    (None, Field::WifiTimeout, "Wi-Fi join timeout (s)"),
];

struct App {
    cfg: SimConfig,
    path: std::path::PathBuf,
    selected: usize,
    preset_idx: usize,
    editing: Option<String>,
    status: String,
    dirty: bool,
}

impl App {
    fn new(cfg: SimConfig, path: &Path) -> Self {
        Self {
            cfg,
            path: path.to_path_buf(),
            selected: 0,
            preset_idx: 0,
            editing: None,
            status: format!("Loaded {}", path.display()),
            dirty: false,
        }
    }

    fn current_field(&self) -> Field {
        FIELDS[self.selected].1
    }

    fn value_string(&self, f: Field) -> String {
        match f {
            Field::Chip => self.cfg.chip.as_str().into(),
            Field::Dash => check(self.cfg.pumps.dash),
            Field::Omnipod5 => check(self.cfg.pumps.omnipod5),
            Field::Ypsopump => check(self.cfg.pumps.ypsopump),
            Field::Medtrum => check(self.cfg.pumps.medtrum),
            Field::Tandem => check(self.cfg.pumps.tandem),
            Field::Dexcom => check(self.cfg.cgms.dexcom),
            Field::VirtualPerson => check(self.cfg.cgms.virtual_person),
            Field::CaresensAir => check(self.cfg.cgms.caresens_air),
            Field::Display => check(self.cfg.features.display),
            Field::UsbControl => check(self.cfg.features.usb_control),
            Field::DisplaySda => self.cfg.features.display_sda.to_string(),
            Field::DisplayScl => self.cfg.features.display_scl.to_string(),
            Field::LogKb => self.cfg.board.log_kb.to_string(),
            Field::TandemHistory => self.cfg.board.tandem_history.to_string(),
            Field::MedtrumModel => format!(
                "{} ({})",
                self.cfg.board.medtrum_default_model.as_str(),
                self.cfg.board.medtrum_default_model.serial()
            ),
            Field::Tz => self.cfg.board.tz.clone(),
            Field::ApSsidPrefix => self.cfg.board.ap_ssid_prefix.clone(),
            Field::ApPassword => self.cfg.board.ap_password.clone(),
            Field::WifiTimeout => self.cfg.board.wifi_join_timeout_s.to_string(),
        }
    }

    fn activate(&mut self) {
        match self.current_field() {
            Field::Chip => {
                let next = match self.cfg.chip {
                    Chip::Esp32S3 => Chip::Esp32C3,
                    Chip::Esp32C3 => Chip::Esp32S3,
                };
                self.cfg.set_chip(next);
                self.dirty = true;
            }
            Field::Dash => {
                self.cfg.pumps.dash = !self.cfg.pumps.dash;
                if !self.cfg.pumps.dash {
                    self.cfg.pumps.omnipod5 = false;
                }
                self.dirty = true;
            }
            Field::Omnipod5 => {
                self.cfg.pumps.omnipod5 = !self.cfg.pumps.omnipod5;
                if self.cfg.pumps.omnipod5 {
                    self.cfg.pumps.dash = true;
                }
                self.dirty = true;
            }
            Field::Ypsopump => {
                self.cfg.pumps.ypsopump = !self.cfg.pumps.ypsopump;
                self.dirty = true;
            }
            Field::Medtrum => {
                self.cfg.pumps.medtrum = !self.cfg.pumps.medtrum;
                self.dirty = true;
            }
            Field::Tandem => {
                self.cfg.pumps.tandem = !self.cfg.pumps.tandem;
                self.dirty = true;
            }
            Field::Dexcom => {
                self.cfg.cgms.dexcom = !self.cfg.cgms.dexcom;
                self.dirty = true;
            }
            Field::VirtualPerson => {
                self.cfg.cgms.virtual_person = !self.cfg.cgms.virtual_person;
                self.dirty = true;
            }
            Field::CaresensAir => {
                self.cfg.cgms.caresens_air = !self.cfg.cgms.caresens_air;
                self.dirty = true;
            }
            Field::Display => {
                self.cfg.features.display = !self.cfg.features.display;
                self.dirty = true;
            }
            Field::UsbControl => {
                self.cfg.features.usb_control = !self.cfg.features.usb_control;
                self.dirty = true;
            }
            Field::MedtrumModel => {
                self.cfg.board.medtrum_default_model =
                    self.cfg.board.medtrum_default_model.toggle();
                self.dirty = true;
            }
            editable => {
                self.editing = Some(self.value_string(editable));
            }
        }
    }

    fn commit_edit(&mut self) {
        let Some(val) = self.editing.take() else {
            return;
        };
        let f = self.current_field();
        let trimmed = val.trim();
        match f {
            Field::DisplaySda => {
                if let Ok(v) = trimmed.parse() {
                    self.cfg.features.display_sda = v;
                    self.dirty = true;
                }
            }
            Field::DisplayScl => {
                if let Ok(v) = trimmed.parse() {
                    self.cfg.features.display_scl = v;
                    self.dirty = true;
                }
            }
            Field::LogKb => {
                if let Ok(v) = trimmed.parse() {
                    self.cfg.board.log_kb = v;
                    self.dirty = true;
                }
            }
            Field::TandemHistory => {
                if let Ok(v) = trimmed.parse() {
                    self.cfg.board.tandem_history = v;
                    self.dirty = true;
                }
            }
            Field::WifiTimeout => {
                if let Ok(v) = trimmed.parse() {
                    self.cfg.board.wifi_join_timeout_s = v;
                    self.dirty = true;
                }
            }
            Field::Tz => {
                self.cfg.board.tz = trimmed.to_string();
                self.dirty = true;
            }
            Field::ApSsidPrefix => {
                self.cfg.board.ap_ssid_prefix = trimmed.to_string();
                self.dirty = true;
            }
            Field::ApPassword => {
                self.cfg.board.ap_password = val;
                self.dirty = true;
            }
            _ => {}
        }
    }

    fn cycle_preset(&mut self) {
        let presets = SimConfig::presets();
        self.preset_idx = (self.preset_idx + 1) % presets.len();
        let (name, cfg) = &presets[self.preset_idx];
        self.cfg = cfg.clone();
        self.dirty = true;
        self.status = format!("Preset: {name}");
    }

    fn save(&mut self) {
        match self.cfg.save(&self.path) {
            Ok(()) => {
                self.dirty = false;
                self.status = format!("Saved {}", self.path.display());
            }
            Err(e) => {
                self.status = format!("Save error: {e}");
            }
        }
    }
}

fn check(b: bool) -> String {
    if b { "[x]" } else { "[ ]" }.into()
}

fn status_color(s: BudgetStatus) -> Color {
    match s {
        BudgetStatus::Ok => Color::Green,
        BudgetStatus::Tight => Color::Yellow,
        BudgetStatus::Overflow => Color::Red,
    }
}

fn draw(frame: &mut Frame, app: &App) {
    let outer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Min(10),
            Constraint::Length(3),
        ])
        .split(frame.area());

    let dirty_mark = if app.dirty { " *" } else { "" };
    let header = Paragraph::new(Line::from(vec![
        Span::styled(
            " ESP-Sim Configurator ",
            Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
        ),
        Span::raw(format!("— {}{dirty_mark} ({})", app.path.display(), app.cfg.chip.as_str())),
    ]))
    .block(Block::default().borders(Borders::ALL));
    frame.render_widget(header, outer[0]);

    let body = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(outer[1]);

    // Left: interactive option list.
    let items: Vec<ListItem> = FIELDS
        .iter()
        .enumerate()
        .map(|(i, &(group, field, label))| {
            let val = if i == app.selected {
                app.editing
                    .as_ref()
                    .map(|e| format!("{e}_"))
                    .unwrap_or_else(|| app.value_string(field))
            } else {
                app.value_string(field)
            };
            let prefix = match group {
                Some(g) => format!("[{g}] "),
                None => "  ".into(),
            };
            let line = Line::from(vec![
                Span::styled(prefix, Style::default().fg(Color::DarkGray)),
                Span::styled(
                    format!("{val:<12} "),
                    Style::default().fg(Color::Yellow),
                ),
                Span::raw(label),
            ]);
            ListItem::new(line)
        })
        .collect();
    let mut state = ListState::default();
    state.select(Some(app.selected));
    let list = List::new(items)
        .block(Block::default().title("Configuration").borders(Borders::ALL))
        .highlight_style(
            Style::default()
                .bg(Color::Blue)
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        );
    frame.render_stateful_widget(list, body[0], &mut state);

    // Right: live budget gauges, Cargo features, validation messages.
    let report = budget::estimate(&app.cfg);
    let plan = codegen::build_plan(&app.cfg);
    let (errors, warnings) = app.cfg.validate();

    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(4),
            Constraint::Length(4),
            Constraint::Length(6),
            Constraint::Min(4),
        ])
        .split(body[1]);

    let flash_gauge = Gauge::default()
        .block(
            Block::default()
                .title("Flash OTA Slot")
                .borders(Borders::ALL),
        )
        .gauge_style(Style::default().fg(status_color(report.flash_status)))
        .percent(report.flash_pct.min(100) as u16)
        .label(format!(
            "{} / {} KB ({}%)",
            report.flash_used_kb, report.flash_limit_kb, report.flash_pct
        ));
    frame.render_widget(flash_gauge, right[0]);

    let ram_gauge = Gauge::default()
        .block(
            Block::default()
                .title("Internal SRAM")
                .borders(Borders::ALL),
        )
        .gauge_style(Style::default().fg(status_color(report.ram_status)))
        .percent(report.ram_pct.min(100) as u16)
        .label(format!(
            "{} / {} KB ({}%)",
            report.ram_used_kb, report.ram_limit_kb, report.ram_pct
        ));
    frame.render_widget(ram_gauge, right[1]);

    let feats = Paragraph::new(format!(
        "target: {}\nfeatures: {}",
        plan.target,
        plan.features.join(",")
    ))
    .wrap(Wrap { trim: false })
    .block(Block::default().title("Cargo Build").borders(Borders::ALL));
    frame.render_widget(feats, right[2]);

    let mut msg_lines = Vec::new();
    for e in errors {
        msg_lines.push(Line::from(Span::styled(
            format!("ERR: {e}"),
            Style::default().fg(Color::Red),
        )));
    }
    for w in warnings {
        msg_lines.push(Line::from(Span::styled(
            format!("WARN: {w}"),
            Style::default().fg(Color::Yellow),
        )));
    }
    for n in report.notes {
        msg_lines.push(Line::from(Span::styled(
            format!("• {n}"),
            Style::default().fg(Color::Gray),
        )));
    }
    if msg_lines.is_empty() {
        msg_lines.push(Line::from(Span::styled(
            "All checks OK",
            Style::default().fg(Color::Green),
        )));
    }
    let notes = Paragraph::new(msg_lines)
        .wrap(Wrap { trim: false })
        .block(Block::default().title("Diagnostics").borders(Borders::ALL));
    frame.render_widget(notes, right[3]);

    let help = if app.editing.is_some() {
        "Enter: commit  Esc: cancel  Backspace: delete"
    } else {
        "↑/↓: move  Space/Enter: toggle/edit  p: preset  s: save  q: quit"
    };
    let footer = Paragraph::new(format!("{help}   |   {}", app.status))
        .block(Block::default().borders(Borders::ALL));
    frame.render_widget(footer, outer[2]);
}

pub fn run(cfg: SimConfig, path: &Path) -> Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = ratatui::backend::CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let res = run_loop(&mut terminal, App::new(cfg, path));

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;
    res
}

fn run_loop(
    terminal: &mut Terminal<ratatui::backend::CrosstermBackend<io::Stdout>>,
    mut app: App,
) -> Result<()> {
    loop {
        terminal.draw(|f| draw(f, &app))?;
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            if let Some(ref mut buf) = app.editing {
                match key.code {
                    KeyCode::Enter => app.commit_edit(),
                    KeyCode::Esc => app.editing = None,
                    KeyCode::Backspace => {
                        buf.pop();
                    }
                    KeyCode::Char(c) => buf.push(c),
                    _ => {}
                }
                continue;
            }
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc => break,
                KeyCode::Up | KeyCode::Char('k') => {
                    if app.selected > 0 {
                        app.selected -= 1;
                    } else {
                        app.selected = FIELDS.len() - 1;
                    }
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    app.selected = (app.selected + 1) % FIELDS.len();
                }
                KeyCode::Char(' ') | KeyCode::Enter => app.activate(),
                KeyCode::Char('p') => app.cycle_preset(),
                KeyCode::Char('s') => app.save(),
                _ => {}
            }
        }
    }
    Ok(())
}
