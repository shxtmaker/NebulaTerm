use crate::{
    icons::{AppIcon, icon},
    theme,
};
use core_model::i18n::{Lang, tr};
use gpui::{prelude::*, *};
use gpui_component::input::{Input, InputState};
use std::path::{Path, PathBuf};

// 原生文件选择对话框必须在释放当前 GPUI 实体借用后调用。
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

pub fn confirm_dialog(
    lang: Lang,
    window: &mut Window,
    cx: &mut App,
    description: &str,
) -> Task<bool> {
    let buttons = [tr(lang, "common.cancel"), tr(lang, "common.continue")];
    let answer = window.prompt(
        PromptLevel::Warning,
        tr(lang, "files.confirm_title"),
        Some(description),
        &buttons,
        cx,
    );
    cx.spawn(async move |_| answer.await == Ok(1))
}

/// 统一控件尺寸常量：标准工具栏控件与 `gpui_component::Input` 均保持 32px 等高。
pub const CONTROL_HEIGHT: f32 = 32.;
pub const COMPACT_HEIGHT: f32 = 28.;

fn icon_button_base(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(CONTROL_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_3()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(theme::panel())
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme::text())
        .whitespace_nowrap()
        .cursor_pointer()
        .child(icon(kind, 14.))
        .child(label.into())
}

pub fn icon_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    icon_button_base(id, kind, label).hover(|style| style.bg(theme::hover()))
}

pub fn primary_icon_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    icon_button_base(id, kind, label)
        .bg(theme::accent())
        .border_color(theme::accent())
        .text_color(rgb(0xffffff))
        .hover(|style| style.opacity(0.9))
}

pub fn danger_icon_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    icon_button_base(id, kind, label)
        .border_color(theme::red().opacity(0.45))
        .text_color(theme::red())
        .hover(|style| style.bg(theme::red_soft()))
}

pub fn compact_button(id: impl Into<ElementId>, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(COMPACT_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(theme::panel())
        .text_xs()
        .text_color(theme::text())
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| style.bg(theme::hover()))
        .child(label.into())
}

fn compact_icon_button_base(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(COMPACT_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(theme::panel())
        .text_xs()
        .text_color(theme::text())
        .whitespace_nowrap()
        .cursor_pointer()
        .child(icon(kind, 13.))
        .child(label.into())
}

pub fn compact_icon_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    compact_icon_button_base(id, kind, label).hover(|style| style.bg(theme::hover()))
}

/// 顶部一体栏专用轻量按钮，弱化外框以与标题栏底色自然融合。
pub fn titlebar_icon_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .h(px(COMPACT_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(theme::subtle_border())
        .bg(theme::panel().opacity(0.65))
        .text_xs()
        .text_color(theme::muted())
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| {
            style
                .bg(theme::hover())
                .border_color(theme::border())
                .text_color(theme::text())
        })
        .child(icon(kind, 13.))
        .child(label.into())
}

/// 顶部一体栏专用强调态按钮（如 AI 助手开关）。
pub fn titlebar_accent_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
    active: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .h(px(COMPACT_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(if active {
            theme::accent()
        } else {
            theme::accent().opacity(0.35)
        })
        .bg(if active {
            theme::accent_soft()
        } else {
            theme::panel().opacity(0.85)
        })
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(theme::accent())
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| {
            style
                .bg(theme::accent_soft())
                .border_color(theme::accent())
                .text_color(theme::accent())
        })
        .child(icon(kind, 13.))
        .child(label.into())
}

/// 顶部一体栏专用方形图标按钮。
pub fn titlebar_square_button(id: impl Into<ElementId>, kind: AppIcon) -> Stateful<Div> {
    div()
        .id(id)
        .occlude()
        .size(px(COMPACT_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded_md()
        .border_1()
        .border_color(theme::subtle_border())
        .bg(theme::panel().opacity(0.65))
        .text_color(theme::muted())
        .cursor_pointer()
        .hover(|style| {
            style
                .bg(theme::hover())
                .border_color(theme::border())
                .text_color(theme::text())
        })
        .child(icon(kind, 13.))
}

/// 统一的分段切换容器（用于顶栏工作区切换、筛选切换、视图切换等）。
pub fn segmented_group(height_px: f32) -> Div {
    div()
        .h(px(height_px))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_0p5()
        .p(px(2.))
        .rounded_lg()
        .bg(theme::background())
        .border_1()
        .border_color(theme::border())
}

/// 分段切换容器内的单项按钮。
pub fn segment_item(
    id: impl Into<ElementId>,
    kind: Option<AppIcon>,
    label: impl Into<SharedString>,
    active: bool,
    accent_color: Hsla,
) -> Stateful<Div> {
    div()
        .id(id)
        .h_full()
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(if active {
            accent_color.opacity(0.38)
        } else {
            rgba(0x00000000).into()
        })
        .bg(if active {
            theme::elevated()
        } else {
            rgba(0x00000000).into()
        })
        .text_xs()
        .font_weight(if active {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_color(if active {
            theme::text()
        } else {
            theme::muted()
        })
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| {
            style
                .bg(if active {
                    theme::elevated()
                } else {
                    theme::hover().opacity(0.65)
                })
                .text_color(theme::text())
        })
        .when_some(kind, |el, k| {
            el.child(
                div()
                    .text_color(if active { accent_color } else { theme::muted() })
                    .child(icon(k, 13.)),
            )
        })
        .child(label.into())
}

pub fn compact_primary_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    compact_icon_button_base(id, kind, label)
        .bg(theme::accent())
        .border_color(theme::accent())
        .text_color(rgb(0xffffff))
        .hover(|style| style.opacity(0.9))
}

pub fn compact_danger_button(
    id: impl Into<ElementId>,
    kind: AppIcon,
    label: impl Into<SharedString>,
) -> Stateful<Div> {
    compact_icon_button_base(id, kind, label)
        .border_color(theme::red().opacity(0.45))
        .text_color(theme::red())
        .hover(|style| style.bg(theme::red_soft()))
}

pub fn square_icon_button(id: impl Into<ElementId>, kind: AppIcon, size_px: f32) -> Stateful<Div> {
    let icon_px = (size_px * 0.48).clamp(12., 18.);
    div()
        .id(id)
        .size(px(size_px))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .rounded_md()
        .border_1()
        .border_color(theme::border())
        .bg(theme::panel())
        .text_color(theme::muted())
        .cursor_pointer()
        .hover(|style| style.bg(theme::hover()).text_color(theme::text()))
        .child(icon(kind, icon_px))
}

pub fn select_chip_with_icon(
    id: impl Into<ElementId>,
    kind: Option<AppIcon>,
    label: impl Into<SharedString>,
    selected: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(30.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .justify_center()
        .gap_1p5()
        .px_2p5()
        .rounded_md()
        .border_1()
        .border_color(if selected {
            theme::accent()
        } else {
            theme::border()
        })
        .bg(if selected {
            theme::accent_soft()
        } else {
            theme::panel()
        })
        .text_xs()
        .font_weight(if selected {
            FontWeight::MEDIUM
        } else {
            FontWeight::NORMAL
        })
        .text_color(if selected {
            theme::accent()
        } else {
            theme::muted()
        })
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| {
            style.bg(if selected {
                theme::accent_soft()
            } else {
                theme::hover()
            })
        })
        .when_some(kind, |el, k| el.child(icon(k, 13.)))
        .child(label.into())
}

pub fn checkbox_button(
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    checked: bool,
) -> Stateful<Div> {
    div()
        .id(id)
        .h(px(CONTROL_HEIGHT))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_2()
        .px_3()
        .rounded_md()
        .border_1()
        .border_color(if checked {
            theme::accent()
        } else {
            theme::border()
        })
        .bg(if checked {
            theme::accent_soft()
        } else {
            theme::panel()
        })
        .text_xs()
        .font_weight(FontWeight::MEDIUM)
        .text_color(if checked {
            theme::text()
        } else {
            theme::muted()
        })
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|style| {
            style.bg(if checked {
                theme::accent_soft()
            } else {
                theme::hover()
            })
        })
        .child(
            div()
                .size(px(15.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded(px(4.))
                .border_1()
                .border_color(if checked {
                    theme::accent()
                } else {
                    theme::muted()
                })
                .bg(if checked {
                    theme::accent()
                } else {
                    theme::background()
                })
                .when(checked, |box_div| {
                    box_div
                        .text_color(rgb(0xffffff))
                        .child(icon(AppIcon::Check, 11.))
                }),
        )
        .child(label.into())
}

pub fn field(label: impl Into<SharedString>, state: &Entity<InputState>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1p5()
        .w_full()
        .min_w_0()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::muted())
                .child(label.into()),
        )
        .child(
            div()
                .w_full()
                .flex()
                .child(Input::new(state).flex_1().min_w_0()),
        )
}

pub fn text_area(label: impl Into<SharedString>, state: &Entity<InputState>, height: f32) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1p5()
        .w_full()
        .min_w_0()
        .child(
            div()
                .text_xs()
                .font_weight(FontWeight::MEDIUM)
                .text_color(theme::muted())
                .child(label.into()),
        )
        .child(
            div()
                .w_full()
                .flex()
                .child(Input::new(state).flex_1().min_w_0().h(px(height))),
        )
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
        .h(px(22.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .px_2()
        .rounded_md()
        .bg(color.opacity(0.14))
        .border_1()
        .border_color(color.opacity(0.28))
        .text_xs()
        .text_color(color)
        .whitespace_nowrap()
        .child(value.into())
}

pub fn icon_badge(kind: AppIcon, value: impl Into<SharedString>, color: Hsla) -> Div {
    div()
        .h(px(22.))
        .flex_shrink_0()
        .flex()
        .items_center()
        .gap_1()
        .px_2()
        .rounded_md()
        .bg(color.opacity(0.14))
        .border_1()
        .border_color(color.opacity(0.28))
        .text_xs()
        .text_color(color)
        .whitespace_nowrap()
        .child(icon(kind, 12.))
        .child(value.into())
}

pub fn section_title(title: impl Into<SharedString>, subtitle: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .text_xl()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
        .child(
            div()
                .text_xs()
                .text_color(theme::muted())
                .child(subtitle.into()),
        )
}

pub fn page_header(
    kind: AppIcon,
    title: impl Into<SharedString>,
    subtitle: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .items_center()
        .gap_3()
        .child(
            div()
                .size(px(36.))
                .flex_shrink_0()
                .flex()
                .items_center()
                .justify_center()
                .rounded_lg()
                .bg(theme::accent_soft())
                .border_1()
                .border_color(theme::accent().opacity(0.28))
                .text_color(theme::accent())
                .child(icon(kind, 18.)),
        )
        .child(section_title(title, subtitle))
}

pub fn card_header(kind: AppIcon, title: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .items_center()
        .gap_2()
        .child(div().text_color(theme::accent()).child(icon(kind, 16.)))
        .child(
            div()
                .text_base()
                .font_weight(FontWeight::SEMIBOLD)
                .child(title.into()),
        )
}

pub fn empty_with_icon(
    kind: AppIcon,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    div()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_3()
        .pt_10()
        .pb_5()
        .px_6()
        .w_full()
        .child(
            div()
                .size(px(60.))
                .flex()
                .items_center()
                .justify_center()
                .rounded_2xl()
                .bg(theme::accent_soft())
                .border_1()
                .border_color(theme::accent().opacity(0.28))
                .text_color(theme::accent())
                .child(icon(kind, 26.)),
        )
        .child(
            div()
                .text_lg()
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(theme::text())
                .child(title.into()),
        )
        .child(
            div()
                .text_sm()
                .text_color(theme::muted())
                .max_w(px(580.))
                .text_center()
                .child(detail.into()),
        )
}
