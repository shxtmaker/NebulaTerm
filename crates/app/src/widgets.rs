use crate::theme;
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use std::path::{Path, PathBuf};

// Native modal loops must start after the current GPUI entity borrow is released.
pub fn pick_path(cx: &App, prompt: &str, directory: bool) -> Task<anyhow::Result<Option<PathBuf>>> {
    let selected = cx.prompt_for_paths(PathPromptOptions {
        files: !directory,
        directories: directory,
        multiple: false,
        prompt: Some(prompt.to_owned().into()),
    });
    cx.spawn(async move |_| Ok(selected.await??.and_then(|paths| paths.into_iter().next())))
}

pub fn save_path(cx: &App, directory: &Path, name: &str) -> Task<anyhow::Result<Option<PathBuf>>> {
    let selected = cx.prompt_for_new_path(directory, Some(name));
    cx.spawn(async move |_| Ok(selected.await??))
}

pub fn confirm_dialog(window: &mut Window, cx: &mut App, description: &str) -> Task<bool> {
    let answer = window.prompt(
        PromptLevel::Warning,
        "Confirm SFTP operation",
        Some(description),
        &["Cancel", "Continue"],
        cx,
    );
    cx.spawn(async move |_| answer.await == Ok(1))
}

pub fn button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .justify_center()
        .gap_2()
        .px_3()
        .py_2()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(theme::panel())
        .text_sm()
        .text_color(theme::text())
        .cursor_pointer()
        .hover(|style| style.bg(theme::elevated()))
        .child(label.into())
}

pub fn primary(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    button(id, label)
        .bg(theme::accent())
        .border_color(theme::accent())
        .text_color(rgb(0xffffff))
}

pub fn field(label: impl Into<SharedString>, state: &Entity<InputState>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .w_full()
        .child(div().text_xs().text_color(theme::muted()).child(label.into()))
        .child(Input::new(state))
}

pub fn text_area(
    label: impl Into<SharedString>,
    state: &Entity<InputState>,
    height: f32,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .w_full()
        .child(div().text_xs().text_color(theme::muted()).child(label.into()))
        .child(Input::new(state).h(px(height)))
}

pub fn input(
    value: &str,
    placeholder: &str,
    window: &mut Window,
    cx: &mut App,
) -> Entity<InputState> {
    let value = value.to_owned();
    let placeholder = placeholder.to_owned();
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .default_value(value)
    })
}

pub fn badge(value: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .px_2()
        .py_1()
        .rounded_md()
        .text_xs()
        .bg(theme::elevated())
        .text_color(color)
        .child(value.into())
}

pub fn section_title(
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .text_2xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(
            div()
                .text_sm()
                .text_color(theme::muted())
                .child(subtitle.into()),
        )
}

pub fn empty(title: impl Into<SharedString>, detail: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_3()
        .p_12()
        .w_full()
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::MEDIUM)
                .child(title.into()),
        )
        .child(
            div()
                .text_sm()
                .text_color(theme::muted())
                .max_w(px(430.))
                .text_center()
                .child(detail.into()),
        )
}
