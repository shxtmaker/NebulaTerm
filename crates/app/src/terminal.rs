use crate::theme;
use anyhow::{Result, bail};
use gpui::{prelude::*, *};
use ssh_transport::{TerminalSession, TerminalViewport, ViewportCell};
use std::{ops::Range, time::Duration};

const FONT: &str = "Consolas";
type CellPosition = (u16, u16);

struct TerminalKeyBindings;
impl Global for TerminalKeyBindings {}

pub struct TerminalView {
    session: TerminalSession,
    focus: FocusHandle,
    font_size: Pixels,
    viewport: TerminalViewport,
    visible: bool,
    finished: bool,
    error: Option<String>,
    notice: Option<String>,
    bounds: Option<Bounds<Pixels>>,
    cell_size: Size<Pixels>,
    last_resize: Option<(u16, u16)>,
    selection: Option<(CellPosition, CellPosition)>,
    selecting: bool,
    preedit: String,
    ime_selection: Range<usize>,
    ime_line: Option<ShapedLine>,
    // Context::spawn supplies a WeakEntity. Dropping this owned task cancels it;
    // neither the timer nor an input listener keeps the terminal alive.
    _refresh: Task<()>,
}

impl TerminalView {
    pub fn new(mut session: TerminalSession, font_size: f32, cx: &mut Context<Self>) -> Self {
        // GPUI resolves actions before key events. Suppress Root's focus-traversal
        // bindings only in terminals so Tab reaches the PTY instead of the UI.
        if !cx.has_global::<TerminalKeyBindings>() {
            cx.bind_keys([
                KeyBinding::new("tab", NoAction, Some("Terminal")),
                KeyBinding::new("shift-tab", NoAction, Some("Terminal")),
            ]);
            cx.set_global(TerminalKeyBindings);
        }
        let finished = session.is_finished();
        let viewport = session.viewport();
        let refresh = cx.spawn(async move |this, cx| {
            loop {
                smol::Timer::after(Duration::from_millis(40)).await;
                if this
                    .update(cx, |this, cx| {
                        // 标签页处于后台隐藏状态时跳过轮询与快照提取，避免空闲开销。
                        if !this.visible {
                            return;
                        }
                        this.refresh_from_session(cx);
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        Self {
            session,
            focus: cx.focus_handle(),
            font_size: px(if font_size.is_finite() {
                font_size.clamp(8., 48.)
            } else {
                14.
            }),
            viewport,
            visible: true,
            finished,
            error: None,
            notice: None,
            bounds: None,
            cell_size: size(px(1.), px(1.)),
            last_resize: None,
            selection: None,
            selecting: false,
            preedit: String::new(),
            ime_selection: 0..0,
            ime_line: None,
            _refresh: refresh,
        }
    }

    /// 切换终端视图可见性；隐藏时后台刷新不做任何工作，恢复可见时按需同步并通知重绘。
    #[allow(dead_code)]
    pub fn set_visible(&mut self, visible: bool, cx: &mut Context<Self>) {
        if self.visible == visible {
            return;
        }
        self.visible = visible;
        if visible {
            self.refresh_from_session(cx);
        }
    }

    fn refresh_from_session(&mut self, cx: &mut Context<Self>) {
        let now_finished = self.session.is_finished();
        let next = self.session.viewport_if_changed(self.viewport.generation);
        if now_finished == self.finished && next.is_none() {
            return;
        }
        self.finished = now_finished;
        if let Some(viewport) = next {
            self.apply_viewport(viewport);
        }
        // Keep reading after child exit: the PTY reader can still be
        // draining its final output. The task ends with the view.
        cx.notify();
    }

    fn apply_viewport(&mut self, viewport: TerminalViewport) {
        // Do not silently copy different output under an old highlight.
        if (self.selection.is_some() || self.selecting)
            && !viewport.same_visible_text(&self.viewport)
        {
            self.selection = None;
            self.selecting = false;
        }
        self.viewport = viewport;
    }

    fn sync_viewport(&mut self) {
        if let Some(viewport) = self.session.viewport_if_changed(self.viewport.generation) {
            self.apply_viewport(viewport);
        }
    }

    // The shell's existing API uses no context argument; GPUI's trait does.
    pub fn focus_handle(&self) -> FocusHandle {
        self.focus.clone()
    }

    pub fn send(&mut self, bytes: &[u8]) -> Result<()> {
        if self.finished || self.session.is_finished() {
            self.finished = true;
            bail!("Terminal process has exited; nothing was sent");
        }
        self.session.scroll_to_bottom();
        if let Err(error) = self.session.write(bytes) {
            self.error = Some(format!("Terminal input failed: {error:#}"));
            return Err(error);
        }
        self.selection = None;
        self.notice = None;
        Ok(())
    }

    pub fn text_snapshot(&self) -> String {
        self.session.contents()
    }

    fn send_input(&mut self, bytes: &[u8], cx: &mut Context<Self>) {
        if let Err(error) = self.send(bytes) {
            self.error = Some(format!("Input not sent: {error:#}"));
        }
        cx.notify();
    }

    fn paste(&mut self, cx: &mut Context<Self>) {
        let Some(text) = cx.read_from_clipboard().and_then(|item| item.text()) else {
            self.notice = Some("The clipboard contains no text.".into());
            cx.notify();
            return;
        };
        self.sync_viewport();
        match text_input_bytes(&text, self.viewport.bracketed_paste()) {
            Ok(bytes) if !bytes.is_empty() => self.send_input(&bytes, cx),
            Ok(_) => {}
            Err(error) => {
                self.notice = Some(error.to_string());
                cx.notify();
            }
        }
    }

    fn on_key_down(&mut self, event: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        self.sync_viewport();
        let key = &event.keystroke;
        if key.modifiers.control
            && key.modifiers.shift
            && !key.modifiers.alt
            && !key.modifiers.platform
        {
            if key.key.eq_ignore_ascii_case("c") {
                let text = self
                    .selection
                    .map(|selection| selection_text(&self.session, &self.viewport, selection))
                    .unwrap_or_else(|| self.text_snapshot());
                cx.write_to_clipboard(ClipboardItem::new_string(text));
                self.notice = Some(
                    if self.selection.is_some() {
                        "Selection copied."
                    } else {
                        "Visible screen copied (not scrollback)."
                    }
                    .into(),
                );
                cx.stop_propagation();
                window.prevent_default();
                cx.notify();
                return;
            }
            if key.key.eq_ignore_ascii_case("v") {
                self.paste(cx);
                cx.stop_propagation();
                window.prevent_default();
                return;
            }
        }
        // Let the native input service edit/commit an active composition.
        if !self.preedit.is_empty() {
            return;
        }
        if let Some(bytes) = key_bytes(key, self.viewport.application_cursor()) {
            self.send_input(&bytes, cx);
            cx.stop_propagation();
            window.prevent_default();
        }
        // Ordinary text is delivered by EntityInputHandler, not key_char.
    }

    fn layout_grid(&mut self, bounds: Bounds<Pixels>, window: &mut Window) {
        let run = text_run("M", font(FONT), theme::text(), false);
        let sample = window
            .text_system()
            .shape_line("M".into(), self.font_size, &[run], None);
        self.cell_size = size(
            sample.width.max(px(1.)),
            (sample.ascent + sample.descent)
                .max(self.font_size * 1.25)
                .ceil(),
        );
        self.bounds = Some(bounds);
        let Some(dimensions) = grid_dimensions(bounds.size, self.cell_size) else {
            return;
        };
        if self.last_resize == Some(dimensions) || self.finished {
            return;
        }
        // A failed resize is not retried every frame; changing bounds retries it.
        self.last_resize = Some(dimensions);
        self.selection = None;
        match self.session.resize(dimensions.0, dimensions.1) {
            Ok(()) => self.viewport = self.session.viewport(),
            Err(error) => self.error = Some(format!("Terminal resize failed: {error:#}")),
        }
    }

    fn cell_at(&self, position: Point<Pixels>) -> Option<CellPosition> {
        let bounds = self.bounds?;
        let (rows, cols) = self.viewport.size();
        let row = ((position.y - bounds.top()) / self.cell_size.height)
            .floor()
            .max(0.) as u16;
        let col = ((position.x - bounds.left()) / self.cell_size.width)
            .floor()
            .max(0.) as u16;
        Some((
            row.min(rows.saturating_sub(1)),
            col.min(cols.saturating_sub(1)),
        ))
    }

    fn cursor_bounds(&self) -> Option<Bounds<Pixels>> {
        let bounds = self.bounds?;
        let (row, col) = visible_cursor(&self.viewport);
        Some(Bounds::new(
            bounds.origin
                + point(
                    self.cell_size.width * col as f32,
                    self.cell_size.height * row as f32,
                ),
            self.cell_size,
        ))
    }

    fn on_mouse_down(
        &mut self,
        event: &MouseDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.focus.focus(window);
        self.selection = None;
        if self
            .bounds
            .is_some_and(|bounds| bounds.contains(&event.position))
        {
            self.selection = self.cell_at(event.position).map(|cell| (cell, cell));
            self.selecting = true;
        }
        cx.notify();
    }

    fn on_mouse_move(&mut self, event: &MouseMoveEvent, _: &mut Window, cx: &mut Context<Self>) {
        if self.selecting && event.dragging() {
            if let (Some((anchor, _)), Some(cell)) = (self.selection, self.cell_at(event.position))
            {
                self.selection = Some((anchor, cell));
                cx.notify();
            }
        }
    }

    fn on_scroll(&mut self, event: &ScrollWheelEvent, _: &mut Window, cx: &mut Context<Self>) {
        let lines = (event.delta.pixel_delta(self.cell_size.height).y / self.cell_size.height)
            .round() as isize;
        if lines != 0 {
            self.session.scroll(lines);
            if let Some(viewport) = self.session.viewport_if_changed(self.viewport.generation) {
                self.viewport = viewport;
                self.selection = None;
                self.selecting = false;
                cx.notify();
            }
            cx.stop_propagation();
        }
    }

    fn on_mouse_up(&mut self, _: &MouseUpEvent, _: &mut Window, cx: &mut Context<Self>) {
        self.selecting = false;
        // A simple click focuses the terminal; a drag selects inclusive cells.
        if self.selection.is_some_and(|(a, b)| a == b) {
            self.selection = None;
        }
        cx.notify();
    }

    fn paint_grid(&mut self, bounds: Bounds<Pixels>, window: &mut Window, cx: &mut Context<Self>) {
        let focused = self.focus.is_focused(window);
        let cursor = visible_cursor(&self.viewport);
        let selection = self.selection.map(|s| selection_range(&self.viewport, s));
        let (rows, cols) = self.viewport.size();
        let mut paint_error = None;
        window.with_content_mask(Some(ContentMask { bounds }), |window| {
            window.paint_quad(fill(bounds, theme::background()));
            for row in 0..rows {
                for col in 0..cols {
                    let Some(cell) = self.viewport.cell(row, col) else {
                        continue;
                    };
                    if cell.is_wide_continuation() {
                        continue;
                    }
                    let cell_bounds = Bounds::new(
                        bounds.origin
                            + point(
                                self.cell_size.width * col as f32,
                                self.cell_size.height * row as f32,
                            ),
                        size(
                            self.cell_size.width * if cell.is_wide() { 2. } else { 1. },
                            self.cell_size.height,
                        ),
                    );
                    let (mut foreground, mut background) = cell_colors(cell);
                    if selection.is_some_and(|(start, end)| (row, col) >= start && (row, col) < end)
                    {
                        background = theme::accent();
                        foreground = theme::background();
                    }
                    let is_cursor = cursor == (row, col)
                        && !self.viewport.hide_cursor()
                        && !self.finished
                        && self.viewport.scrollback() == 0;
                    if is_cursor && focused {
                        foreground = theme::background();
                        background = theme::text();
                    }
                    window.paint_quad(fill(cell_bounds, background));
                    let text = cell.contents();
                    if !text.is_empty() {
                        let mut cell_font = font(FONT);
                        if cell.bold() {
                            cell_font.weight = FontWeight::BOLD;
                        }
                        if cell.italic() {
                            cell_font.style = FontStyle::Italic;
                        }
                        let run = text_run(text, cell_font, foreground, false);
                        let line = window.text_system().shape_line(
                            text.to_owned().into(),
                            self.font_size,
                            &[run],
                            None,
                        );
                        // Enforce the terminal grid even for fallback/wide glyphs.
                        window.with_content_mask(
                            Some(ContentMask {
                                bounds: cell_bounds,
                            }),
                            |window| {
                                if let Err(error) = line.paint(
                                    cell_bounds.origin,
                                    self.cell_size.height,
                                    window,
                                    cx,
                                ) {
                                    paint_error =
                                        Some(format!("Terminal drawing failed: {error:#}"));
                                }
                            },
                        );
                    }
                    if cell.underline() || (is_cursor && !focused) {
                        window.paint_quad(fill(
                            Bounds::new(
                                point(cell_bounds.left(), cell_bounds.bottom() - px(2.)),
                                size(cell_bounds.size.width, px(1.)),
                            ),
                            if is_cursor && !focused {
                                theme::text()
                            } else {
                                foreground
                            },
                        ));
                    }
                }
            }
            self.ime_line = None;
            if focused && !self.preedit.is_empty() {
                if let Some(cursor_bounds) = self.cursor_bounds() {
                    let run = text_run(&self.preedit, font(FONT), theme::text(), true);
                    let line = window.text_system().shape_line(
                        self.preedit.clone().into(),
                        self.font_size,
                        &[run],
                        None,
                    );
                    window.paint_quad(fill(
                        Bounds::new(
                            cursor_bounds.origin,
                            size(line.width.max(self.cell_size.width), self.cell_size.height),
                        ),
                        theme::elevated(),
                    ));
                    if let Err(error) =
                        line.paint(cursor_bounds.origin, self.cell_size.height, window, cx)
                    {
                        paint_error = Some(format!("IME drawing failed: {error:#}"));
                    }
                    self.ime_line = Some(line);
                }
            }
        });
        if let Some(error) = paint_error {
            if self.error.as_ref() != Some(&error) {
                self.error = Some(error);
                cx.notify();
            }
        }
    }
}

impl Focusable for TerminalView {
    fn focus_handle(&self, _: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Drop for TerminalView {
    fn drop(&mut self) {
        // TerminalSession also guards cleanup in Drop; this explicit close
        // terminates the child when the last view/tab reference is released.
        let _ = self.session.close();
    }
}

impl Render for TerminalView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        if self.session.generation() != self.viewport.generation {
            let next = self.session.viewport();
            self.apply_viewport(next);
        }
        let layout_view = cx.entity();
        let paint_view = cx.entity();
        let (status, status_color) = if let Some(error) = &self.error {
            (error.clone(), theme::red())
        } else if self.finished {
            (
                "Process exited — review terminal output for the exit reason.".into(),
                theme::amber(),
            )
        } else if let Some(notice) = &self.notice {
            (notice.clone(), theme::amber())
        } else {
            (
                "Process running · connection/authentication not verified".into(),
                theme::muted(),
            )
        };
        div()
            .id("terminal")
            .size_full()
            .min_w_0()
            .min_h_0()
            .flex()
            .flex_col()
            .bg(theme::background())
            .track_focus(&self.focus)
            .key_context("Terminal")
            .on_key_down(cx.listener(Self::on_key_down))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .min_w_0()
                    .overflow_hidden()
                    .cursor(CursorStyle::IBeam)
                    .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
                    .on_mouse_move(cx.listener(Self::on_mouse_move))
                    .on_scroll_wheel(cx.listener(Self::on_scroll))
                    .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
                    .child(
                        canvas(
                            move |bounds, window, cx| {
                                layout_view.update(cx, |view, _| view.layout_grid(bounds, window))
                            },
                            move |bounds, _, window, cx| {
                                let focus = paint_view.read(cx).focus.clone();
                                window.handle_input(
                                    &focus,
                                    ElementInputHandler::new(bounds, paint_view.clone()),
                                    cx,
                                );
                                paint_view
                                    .update(cx, |view, cx| view.paint_grid(bounds, window, cx));
                            },
                        )
                        .size_full(),
                    ),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .px_2()
                    .py_1()
                    .border_t_1()
                    .border_color(theme::border())
                    .text_xs()
                    .text_color(status_color)
                    .child(status),
            )
    }
}

// The editable document is only the uncommitted IME buffer, never remote output.
// Once committed, text is sent exactly once and the local buffer is discarded.
impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        actual: &mut Option<Range<usize>>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<String> {
        let bytes = utf16_to_bytes(&self.preedit, range);
        *actual = Some(
            self.preedit[..bytes.start].encode_utf16().count()
                ..self.preedit[..bytes.end].encode_utf16().count(),
        );
        Some(self.preedit[bytes].to_owned())
    }

    fn selected_text_range(
        &mut self,
        _: bool,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        (!self.finished).then(|| UTF16Selection {
            range: self.ime_selection.clone(),
            reversed: false,
        })
    }

    fn marked_text_range(&self, _: &mut Window, _: &mut Context<Self>) -> Option<Range<usize>> {
        (!self.preedit.is_empty()).then(|| 0..self.preedit.encode_utf16().count())
    }

    fn unmark_text(&mut self, _: &mut Window, cx: &mut Context<Self>) {
        // Cancellation must not execute an uncommitted composition.
        self.preedit.clear();
        self.ime_selection = 0..0;
        self.ime_line = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let committed = if let Some(range) = range {
            let bytes = utf16_to_bytes(&self.preedit, range);
            let mut value = self.preedit.clone();
            value.replace_range(bytes, text);
            value
        } else {
            text.to_owned()
        };
        self.preedit.clear();
        self.ime_selection = 0..0;
        self.ime_line = None;
        match text_input_bytes(&committed, false) {
            Ok(bytes) if !bytes.is_empty() => self.send_input(&bytes, cx),
            Ok(_) => cx.notify(),
            Err(error) => {
                self.notice = Some(error.to_string());
                cx.notify();
            }
        }
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        selected: Option<Range<usize>>,
        _: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if let Err(error) = text_input_bytes(text, false) {
            self.preedit.clear();
            self.ime_selection = 0..0;
            self.ime_line = None;
            self.notice = Some(error.to_string());
            cx.notify();
            return;
        }
        let bytes = range
            .map(|range| utf16_to_bytes(&self.preedit, range))
            .unwrap_or(0..self.preedit.len());
        let start = self.preedit[..bytes.start].encode_utf16().count();
        self.preedit.replace_range(bytes, text);
        let length = self.preedit.encode_utf16().count();
        let selected = selected
            .map(|range| (start + range.start).min(length)..(start + range.end).min(length))
            .unwrap_or(length..length);
        let bytes = utf16_to_bytes(&self.preedit, selected);
        self.ime_selection = self.preedit[..bytes.start].encode_utf16().count()
            ..self.preedit[..bytes.end].encode_utf16().count();
        self.ime_line = None;
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        range: Range<usize>,
        _: Bounds<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let mut bounds = self.cursor_bounds()?;
        if let Some(line) = &self.ime_line {
            let bytes = utf16_to_bytes(&self.preedit, range);
            let start = line.x_for_index(bytes.start);
            let end = line.x_for_index(bytes.end);
            bounds.origin.x += start;
            bounds.size.width = (end - start).max(px(1.));
        }
        Some(bounds)
    }

    fn character_index_for_point(
        &mut self,
        position: Point<Pixels>,
        _: &mut Window,
        _: &mut Context<Self>,
    ) -> Option<usize> {
        let bounds = self.cursor_bounds()?;
        if position.y < bounds.top() || position.y > bounds.bottom() {
            return None;
        }
        let byte = self
            .ime_line
            .as_ref()
            .map(|line| line.closest_index_for_x(position.x - bounds.left()))
            .unwrap_or(0);
        Some(self.preedit[..byte].encode_utf16().count())
    }
}

fn grid_dimensions(bounds: Size<Pixels>, cell: Size<Pixels>) -> Option<(u16, u16)> {
    if bounds.width <= px(0.) || bounds.height <= px(0.) {
        return None;
    }
    let rows = (bounds.height / cell.height)
        .floor()
        .clamp(1., i16::MAX as f32) as u16;
    let cols = (bounds.width / cell.width)
        .floor()
        .clamp(1., i16::MAX as f32) as u16;
    Some((rows, cols))
}

fn visible_cursor(viewport: &TerminalViewport) -> CellPosition {
    let (rows, cols) = viewport.size();
    let (row, col) = viewport.cursor_position();
    let row = row.min(rows.saturating_sub(1));
    let mut col = col.min(cols.saturating_sub(1));
    if viewport
        .cell(row, col)
        .is_some_and(ViewportCell::is_wide_continuation)
    {
        col = col.saturating_sub(1);
    }
    (row, col)
}

fn selection_range(
    viewport: &TerminalViewport,
    (a, b): (CellPosition, CellPosition),
) -> (CellPosition, CellPosition) {
    let (mut start, mut end) = if a <= b { (a, b) } else { (b, a) };
    if viewport
        .cell(start.0, start.1)
        .is_some_and(ViewportCell::is_wide_continuation)
    {
        start.1 = start.1.saturating_sub(1);
    }
    end.1 = (end.1
        + if viewport
            .cell(end.0, end.1)
            .is_some_and(ViewportCell::is_wide)
        {
            2
        } else {
            1
        })
    .min(viewport.size().1);
    (start, end)
}

fn selection_text(
    session: &TerminalSession,
    viewport: &TerminalViewport,
    selection: (CellPosition, CellPosition),
) -> String {
    let (start, end) = selection_range(viewport, selection);
    session.selection_contents(start, end)
}

fn text_run(text: &str, font: Font, color: Hsla, underline: bool) -> TextRun {
    TextRun {
        len: text.len(),
        font,
        color,
        background_color: None,
        strikethrough: None,
        underline: underline.then_some(UnderlineStyle {
            color: Some(color),
            thickness: px(1.),
            wavy: false,
        }),
    }
}

fn cell_colors(cell: &ViewportCell) -> (Hsla, Hsla) {
    let foreground = ansi_color(cell.fgcolor(), theme::text());
    let background = ansi_color(cell.bgcolor(), theme::background());
    if cell.inverse() {
        (background, foreground)
    } else {
        (foreground, background)
    }
}

fn ansi_color(color: vt100::Color, default: Hsla) -> Hsla {
    match color {
        vt100::Color::Default => default,
        vt100::Color::Rgb(r, g, b) => {
            rgb((u32::from(r) << 16) | (u32::from(g) << 8) | u32::from(b)).into()
        }
        vt100::Color::Idx(index) => rgb(indexed_rgb(index)).into(),
    }
}

fn indexed_rgb(index: u8) -> u32 {
    const ANSI: [u32; 16] = [
        0x000000, 0xcd0000, 0x00cd00, 0xcdcd00, 0x0000ee, 0xcd00cd, 0x00cdcd, 0xe5e5e5, 0x7f7f7f,
        0xff0000, 0x00ff00, 0xffff00, 0x5c5cff, 0xff00ff, 0x00ffff, 0xffffff,
    ];
    match index {
        0..=15 => ANSI[index as usize],
        16..=231 => {
            let n = u32::from(index - 16);
            let channel = |n| if n == 0 { 0 } else { 55 + n * 40 };
            (channel(n / 36) << 16) | (channel(n / 6 % 6) << 8) | channel(n % 6)
        }
        _ => u32::from(8 + (index - 232) * 10) * 0x010101,
    }
}

fn text_input_bytes(text: &str, bracketed: bool) -> Result<Vec<u8>> {
    // Reject rather than silently transform/execute a pasted script. ESC is also
    // rejected so clipboard data cannot close a bracketed-paste envelope early.
    if text
        .chars()
        .any(|ch| ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}')
    {
        bail!(
            "Paste/text blocked: multiline or control characters require review. Use the confirmed command action; nothing was sent."
        );
    }
    if text.is_empty() {
        return Ok(Vec::new());
    }
    if bracketed {
        Ok(format!("\x1b[200~{text}\x1b[201~").into_bytes())
    } else {
        Ok(text.as_bytes().to_vec())
    }
}

fn key_bytes(key: &Keystroke, application_cursor: bool) -> Option<Vec<u8>> {
    let m = key.modifiers;
    if m.platform {
        return None;
    }
    // Windows AltGr is represented as Ctrl+Alt. Printable AltGr input belongs
    // to the native text service, not the control/meta encoder.
    if m.control
        && m.alt
        && key
            .key_char
            .as_ref()
            .is_some_and(|text| !text.is_empty() && text.chars().all(|ch| !ch.is_control()))
    {
        return None;
    }
    let modifier = 1 + u8::from(m.shift) + 2 * u8::from(m.alt) + 4 * u8::from(m.control);
    let final_char = match key.key.as_str() {
        "up" => Some('A'),
        "down" => Some('B'),
        "right" => Some('C'),
        "left" => Some('D'),
        "home" => Some('H'),
        "end" => Some('F'),
        _ => None,
    };
    if let Some(final_char) = final_char {
        return Some(
            if modifier != 1 {
                format!("\x1b[1;{modifier}{final_char}")
            } else if application_cursor {
                format!("\x1bO{final_char}")
            } else {
                format!("\x1b[{final_char}")
            }
            .into_bytes(),
        );
    }
    let tilde = match key.key.as_str() {
        "insert" => Some(2),
        "delete" => Some(3),
        "pageup" => Some(5),
        "pagedown" => Some(6),
        "f5" => Some(15),
        "f6" => Some(17),
        "f7" => Some(18),
        "f8" => Some(19),
        "f9" => Some(20),
        "f10" => Some(21),
        "f11" => Some(23),
        "f12" => Some(24),
        _ => None,
    };
    if let Some(code) = tilde {
        return Some(
            if modifier == 1 {
                format!("\x1b[{code}~")
            } else {
                format!("\x1b[{code};{modifier}~")
            }
            .into_bytes(),
        );
    }
    let function = match key.key.as_str() {
        "f1" => Some('P'),
        "f2" => Some('Q'),
        "f3" => Some('R'),
        "f4" => Some('S'),
        _ => None,
    };
    if let Some(code) = function {
        return Some(
            if modifier == 1 {
                format!("\x1bO{code}")
            } else {
                format!("\x1b[1;{modifier}{code}")
            }
            .into_bytes(),
        );
    }
    if key.key == "tab" && m.shift {
        return Some(
            if !m.control && !m.alt {
                "\x1b[Z".to_owned()
            } else {
                format!("\x1b[1;{modifier}Z")
            }
            .into_bytes(),
        );
    }
    let basic = match key.key.as_str() {
        "enter" => Some(b'\r'),
        "backspace" => Some(if m.control { 0x08 } else { 0x7f }),
        "tab" => Some(b'\t'),
        "escape" => Some(0x1b),
        _ => None,
    };
    let bytes = if let Some(byte) = basic {
        vec![byte]
    } else if m.control {
        let lower = key.key.to_ascii_lowercase();
        let byte = match lower.as_str() {
            "space" | "@" | "2" => 0,
            "[" | "{" | "3" => 0x1b,
            "\\" | "|" | "4" => 0x1c,
            "]" | "}" | "5" => 0x1d,
            "^" | "6" => 0x1e,
            "_" | "-" | "/" | "7" => 0x1f,
            "?" | "8" => 0x7f,
            value if value.len() == 1 && value.as_bytes()[0].is_ascii_lowercase() => {
                value.as_bytes()[0] & 0x1f
            }
            _ => return None,
        };
        vec![byte]
    } else if m.alt {
        let text = key.key_char.clone().or_else(|| {
            if key.key == "space" {
                Some(" ".into())
            } else if key.key.chars().count() == 1 {
                Some(if m.shift {
                    key.key.to_uppercase()
                } else {
                    key.key.clone()
                })
            } else {
                None
            }
        })?;
        text.into_bytes()
    } else {
        return None;
    };
    Some(if m.alt {
        [vec![0x1b], bytes].concat()
    } else {
        bytes
    })
}

fn utf16_to_bytes(text: &str, range: Range<usize>) -> Range<usize> {
    let offset = |target: usize, round_up: bool| {
        let mut units = 0;
        for (byte, ch) in text.char_indices() {
            if target <= units {
                return byte;
            }
            units += ch.len_utf16();
            if target < units {
                return byte + if round_up { ch.len_utf8() } else { 0 };
            }
        }
        text.len()
    };
    let start = offset(range.start, false);
    if range.is_empty() {
        return start..start;
    }
    start..offset(range.end, true).max(start)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::test;

    fn key(name: &str) -> Keystroke {
        Keystroke::parse(name).unwrap()
    }

    #[test]
    fn special_keys_and_application_cursor() {
        for (name, bytes) in [
            ("enter", "\r"),
            ("backspace", "\x7f"),
            ("tab", "\t"),
            ("shift-tab", "\x1b[Z"),
            ("up", "\x1b[A"),
            ("home", "\x1b[H"),
            ("end", "\x1b[F"),
            ("delete", "\x1b[3~"),
            ("pageup", "\x1b[5~"),
            ("pagedown", "\x1b[6~"),
            ("f1", "\x1bOP"),
            ("f4", "\x1bOS"),
            ("f12", "\x1b[24~"),
        ] {
            assert_eq!(
                key_bytes(&key(name), false).unwrap(),
                bytes.as_bytes(),
                "{name}"
            );
        }
        assert_eq!(key_bytes(&key("left"), true).unwrap(), b"\x1bOD");
        assert_eq!(key_bytes(&key("ctrl-up"), true).unwrap(), b"\x1b[1;5A");
        assert_eq!(
            key_bytes(&key("shift-alt-f5"), false).unwrap(),
            b"\x1b[15;4~"
        );
    }

    #[test]
    fn control_meta_and_native_text() {
        assert_eq!(key_bytes(&key("ctrl-c"), false).unwrap(), [3]);
        assert_eq!(key_bytes(&key("ctrl-z"), false).unwrap(), [26]);
        assert_eq!(key_bytes(&key("ctrl-space"), false).unwrap(), [0]);
        assert_eq!(key_bytes(&key("ctrl-backspace"), false).unwrap(), [8]);
        assert_eq!(key_bytes(&key("alt-x"), false).unwrap(), b"\x1bx");
        assert_eq!(key_bytes(&key("ctrl-alt-c"), false).unwrap(), b"\x1b\x03");
        assert!(key_bytes(&key("x"), false).is_none());
        let mut altgr = key("ctrl-alt-q");
        altgr.key_char = Some("@".into());
        assert!(key_bytes(&altgr, false).is_none());
    }

    #[test]
    fn paste_never_executes_multiline_or_escape_payloads() {
        for text in [
            "echo hi\n",
            "one\rtwo",
            "a\t",
            "\x1b[201~danger",
            "x\u{0085}y",
            "x\u{2028}y",
        ] {
            assert!(text_input_bytes(text, false).is_err());
            assert!(text_input_bytes(text, true).is_err());
        }
        assert_eq!(text_input_bytes("你好", false).unwrap(), "你好".as_bytes());
        assert_eq!(
            text_input_bytes("hello", true).unwrap(),
            b"\x1b[200~hello\x1b[201~"
        );
        assert!(text_input_bytes("", true).unwrap().is_empty());
    }

    #[test]
    fn dimensions_use_only_allocated_grid_bounds() {
        let cell = size(px(8.), px(20.));
        assert_eq!(
            grid_dimensions(size(px(803.), px(401.)), cell),
            Some((20, 100))
        );
        assert_eq!(
            grid_dimensions(size(px(403.), px(401.)), cell),
            Some((20, 50))
        );
        assert_eq!(grid_dimensions(size(px(0.), px(400.)), cell), None);
        assert_eq!(grid_dimensions(size(px(1.), px(1.)), cell), Some((1, 1)));
    }

    #[test]
    fn ansi_palette_attributes_and_cursor_are_preserved() {
        assert_eq!(indexed_rgb(16), 0);
        assert_eq!(indexed_rgb(196), 0xff0000);
        assert_eq!(indexed_rgb(231), 0xffffff);
        assert_eq!(indexed_rgb(232), 0x080808);
        assert_eq!(indexed_rgb(255), 0xeeeeee);
        let mut parser = vt100::Parser::new(4, 12, 0);
        parser.process(b"\x1b[1;4;38;2;10;20;30;48;5;196mX\x1b[3;5H\x1b[?25l\x1b[?1h\x1b[?2004h");
        let viewport = TerminalViewport::from_parser(&parser, 1);
        let cell = viewport.cell(0, 0).unwrap();
        assert!(cell.bold() && cell.underline());
        assert_eq!(
            cell_colors(cell),
            (rgb(0x0a141e).into(), rgb(0xff0000).into())
        );
        assert_eq!(visible_cursor(&viewport), (2, 4));
        assert!(
            viewport.hide_cursor()
                && viewport.application_cursor()
                && viewport.bracketed_paste()
        );
    }

    #[test]
    fn selection_is_direction_independent_and_includes_wide_cells() {
        let mut parser = vt100::Parser::new(3, 12, 0);
        parser.process("ab界cd\r\nsecond".as_bytes());
        let viewport = TerminalViewport::from_parser(&parser, 1);
        assert_eq!(selection_range(&viewport, ((0, 1), (0, 3))), ((0, 1), (0, 4)));
        assert_eq!(selection_range(&viewport, ((0, 3), (0, 1))), ((0, 1), (0, 4)));
        assert_eq!(selection_range(&viewport, ((0, 2), (0, 2))), ((0, 2), (0, 4)));
        assert_eq!(selection_range(&viewport, ((0, 3), (0, 3))), ((0, 2), (0, 4)));
        assert_eq!(selection_range(&viewport, ((0, 4), (1, 2))), ((0, 4), (1, 3)));

        // 仅光标或样式变化不应破坏可见文本一致性，内容变更时应使选区失效。
        parser.process(b"\x1b[2;1H");
        let cursor_moved = TerminalViewport::from_parser(&parser, 2);
        assert!(viewport.same_visible_text(&cursor_moved));

        parser.process(b"Z");
        let text_changed = TerminalViewport::from_parser(&parser, 3);
        assert!(!viewport.same_visible_text(&text_changed));
    }

    #[test]
    fn ime_ranges_respect_surrogates_and_utf8_boundaries() {
        let text = "a\u{1f600}界";
        assert_eq!(utf16_to_bytes(text, 1..3), 1..5);
        assert_eq!(utf16_to_bytes(text, 2..3), 1..5);
        assert_eq!(utf16_to_bytes(text, 2..2), 1..1);
        assert_eq!(utf16_to_bytes(text, 3..99), 5..8);
        assert_eq!(utf16_to_bytes(text, 99..100), 8..8);
    }
}
