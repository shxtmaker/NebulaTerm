//! 终端彩色 Twemoji 解析与离线矢量/缓存渲染模块。
//!
//! 支持标准 Emoji、肤色修饰符 (`U+1F3FB..=U+1F3FF`)、变体选择符 `U+FE0F`、
//! 零宽连接符 (`U+200D` ZWJ) 序列、国旗区域指示符 (`U+1F1E6..=U+1F1FF`)、
//! 键帽序列及子区域标签序列，并映射为标准 Twemoji 小写十六进制码点文件名标识。

use gpui::{
    App, Bounds, Corners, Hsla, Image, ImageFormat, PathBuilder, Pixels, RenderImage, Window, fill,
    point, px, rgb, size,
};
use std::{
    collections::HashMap,
    ops::Range,
    path::{Path, PathBuf},
    sync::Arc,
};

/// 肤色修饰符等级（对应 Unicode `U+1F3FB..=U+1F3FF`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SkinTone {
    Light,
    MediumLight,
    Medium,
    MediumDark,
    Dark,
}

impl SkinTone {
    /// 从字符解析肤色修饰符。
    pub fn from_char(ch: char) -> Option<Self> {
        match ch as u32 {
            0x1F3FB => Some(Self::Light),
            0x1F3FC => Some(Self::MediumLight),
            0x1F3FD => Some(Self::Medium),
            0x1F3FE => Some(Self::MediumDark),
            0x1F3FF => Some(Self::Dark),
            _ => None,
        }
    }

    /// 返回对应的 Unicode 码点。
    #[allow(dead_code)]
    pub fn codepoint(self) -> u32 {
        match self {
            Self::Light => 0x1F3FB,
            Self::MediumLight => 0x1F3FC,
            Self::Medium => 0x1F3FD,
            Self::MediumDark => 0x1F3FE,
            Self::Dark => 0x1F3FF,
        }
    }

    /// 返回 Twemoji 规范肤色填充色（RGB 十六进制）。
    pub fn color_hex(self) -> u32 {
        match self {
            Self::Light => 0xF7DECE,
            Self::MediumLight => 0xF3D2A2,
            Self::Medium => 0xD5AB88,
            Self::MediumDark => 0xAF7E57,
            Self::Dark => 0x7C533E,
        }
    }
}

/// Emoji 簇类别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmojiKind {
    Standard,
    SkinTone,
    Zwj,
    Flag,
    Keycap,
    TagSequence,
}

/// 解析出的单个 Emoji 字符簇及其 Twemoji 标准标识符。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmojiCluster {
    pub text: String,
    pub twemoji_id: String,
    pub kind: EmojiKind,
    pub skin_tone: Option<SkinTone>,
}

#[inline]
fn is_regional_indicator(ch: char) -> bool {
    matches!(ch as u32, 0x1F1E6..=0x1F1FF)
}

#[inline]
fn is_variation_selector(ch: char) -> bool {
    matches!(ch as u32, 0xFE0E | 0xFE0F)
}

#[inline]
fn is_tag_char(ch: char) -> bool {
    matches!(ch as u32, 0xE0020..=0xE007E)
}

#[inline]
fn is_tag_term(ch: char) -> bool {
    ch as u32 == 0xE007F
}

#[inline]
fn is_keycap_base(ch: char) -> bool {
    matches!(ch, '0'..='9' | '#' | '*')
}

/// 判断字符是否具备独立 Emoji 基础码点属性（覆盖常见 Unicode Emoji 区块与常用符号）。
#[inline]
pub fn is_emoji_base(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x203C | 0x2049 | 0x2122 | 0x2139 | 0x2194..=0x2199 | 0x21A9..=0x21AA
        | 0x231A..=0x231B | 0x2328 | 0x23CF | 0x23E9..=0x23F3 | 0x23F8..=0x23FA
        | 0x24C2 | 0x25AA..=0x25AB | 0x25B6 | 0x25C0 | 0x25FB..=0x25FE
        | 0x2600..=0x27BF
        | 0x2934..=0x2935 | 0x2B05..=0x2B07 | 0x2B1B..=0x2B1C | 0x2B50 | 0x2B55
        | 0x3030 | 0x303D | 0x3297 | 0x3299
        | 0x1F000..=0x1F0FF
        | 0x1F170..=0x1F19A
        | 0x1F200..=0x1F2FF
        | 0x1F300..=0x1F6FF
        | 0x1F7E0..=0x1F7EB
        | 0x1F900..=0x1F9FF
        | 0x1FA70..=0x1FAFF
    )
}

/// 判断字符在作为“文本默认型”符号时，是否必须有 `U+FE0F` 才视为彩色 Emoji（避免误伤纯文本箭头/版权号等）。
#[inline]
fn requires_fe0f_presentation(ch: char) -> bool {
    let cp = ch as u32;
    matches!(
        cp,
        0x203C | 0x2049 | 0x2122 | 0x2139 | 0x2194..=0x2199 | 0x21A9..=0x21AA
        | 0x24C2 | 0x25AA..=0x25AB | 0x25B6 | 0x25C0 | 0x25FB..=0x25FE
        | 0x3030 | 0x303D | 0x3297 | 0x3299
    )
}

/// 将单个 Emoji 字符簇转换为标准 Twemoji 小写十六进制码点序列标识（以 `-` 连接）。
///
/// 遵循 Twemoji 命名规范：
/// - 若序列包含 ZWJ (`U+200D`)，保留其中的 `U+FE0F`（如 `1f3f3-fe0f-200d-1f308`）；
/// - 若序列不包含 ZWJ，剥离变体选择符 `U+FE0F` 与 `U+FE0E`（如 `2764-fe0f` -> `2764`，`1f1fa-1f1f8`）。
pub fn to_twemoji_id(cluster: &str) -> String {
    let has_zwj = cluster.contains('\u{200D}');
    let mut parts = Vec::new();
    for ch in cluster.chars() {
        let cp = ch as u32;
        if cp == 0xFE0E || (!has_zwj && cp == 0xFE0F) {
            continue;
        }
        parts.push(format!("{cp:x}"));
    }
    parts.join("-")
}

/// 从给定字节偏移开始尝试读取一个完整的 Emoji 簇，返回 `(消耗字节长度, EmojiCluster)`。
fn consume_emoji_cluster(input: &str) -> Option<(usize, EmojiCluster)> {
    let mut chars = input.char_indices().peekable();
    let (_, first) = *chars.peek()?;

    // 1. 区域指示符国旗对 (U+1F1E6..=U+1F1FF × 2)
    if is_regional_indicator(first) {
        chars.next();
        if let Some(&(_, second)) = chars.peek()
            && is_regional_indicator(second)
        {
            chars.next();
            let end = chars.peek().map_or(input.len(), |(idx, _)| *idx);
            let slice = &input[..end];
            return Some((
                end,
                EmojiCluster {
                    text: slice.to_owned(),
                    twemoji_id: to_twemoji_id(slice),
                    kind: EmojiKind::Flag,
                    skin_tone: None,
                },
            ));
        }
        return None;
    }

    // 2. 键帽序列: [0-9#*] + optional FE0F + U+20E3
    if is_keycap_base(first) {
        chars.next();
        if let Some(&(_, next)) = chars.peek()
            && next == '\u{FE0F}'
        {
            chars.next();
        }
        if let Some(&(_, comb)) = chars.peek()
            && comb == '\u{20E3}'
        {
            chars.next();
            let end = chars.peek().map_or(input.len(), |(idx, _)| *idx);
            let slice = &input[..end];
            return Some((
                end,
                EmojiCluster {
                    text: slice.to_owned(),
                    twemoji_id: to_twemoji_id(slice),
                    kind: EmojiKind::Keycap,
                    skin_tone: None,
                },
            ));
        }
        return None;
    }

    // 3. 标准 / 肤色 / ZWJ / 标签序列
    if !is_emoji_base(first) {
        return None;
    }
    chars.next();

    let mut skin_tone = None;
    let mut has_zwj = false;
    let mut has_tags = false;
    let mut has_fe0f = false;

    // 消费首段修饰符 (FE0E/FE0F/肤色)
    while let Some(&(_, ch)) = chars.peek() {
        if is_variation_selector(ch) {
            if ch == '\u{FE0F}' {
                has_fe0f = true;
            }
            chars.next();
        } else if let Some(tone) = SkinTone::from_char(ch) {
            if skin_tone.is_none() {
                skin_tone = Some(tone);
            }
            chars.next();
        } else {
            break;
        }
    }

    // 标签序列 (如🏴󠁧󠁢󠁥󠁮󠁧󠁿: U+1F3F4 + E0020..=E007E + E007F)
    if first as u32 == 0x1F3F4 {
        let mut saw_tag = false;
        let saved = chars.clone();
        while let Some(&(_, ch)) = chars.peek() {
            if is_tag_char(ch) {
                saw_tag = true;
                chars.next();
            } else {
                break;
            }
        }
        if saw_tag
            && let Some(&(_, term)) = chars.peek()
            && is_tag_term(term)
        {
            chars.next();
            has_tags = true;
        } else {
            chars = saved;
        }
    }

    // ZWJ 连续序列 (\u{200D} + base + optional FE0E/FE0F/skin_tone)
    while let Some(&(_, ch)) = chars.peek() {
        if ch != '\u{200D}' {
            break;
        }
        let mut lookahead = chars.clone();
        lookahead.next(); // skip ZWJ
        let Some(&(_, next_base)) = lookahead.peek() else {
            break;
        };
        if !is_emoji_base(next_base) && !is_regional_indicator(next_base) {
            break;
        }
        has_zwj = true;
        chars = lookahead;
        chars.next(); // consume next_base
        while let Some(&(_, mod_ch)) = chars.peek() {
            if is_variation_selector(mod_ch) {
                if mod_ch == '\u{FE0F}' {
                    has_fe0f = true;
                }
                chars.next();
            } else if let Some(tone) = SkinTone::from_char(mod_ch) {
                if skin_tone.is_none() {
                    skin_tone = Some(tone);
                }
                chars.next();
            } else {
                break;
            }
        }
    }

    // 若文本默认型符号既没有 FE0F 也没有 ZWJ，则保留普通文本渲染。
    if requires_fe0f_presentation(first) && !has_fe0f && !has_zwj {
        return None;
    }

    let end = chars.peek().map_or(input.len(), |(idx, _)| *idx);
    let slice = &input[..end];
    let kind = if has_tags {
        EmojiKind::TagSequence
    } else if has_zwj {
        EmojiKind::Zwj
    } else if skin_tone.is_some() {
        EmojiKind::SkinTone
    } else {
        EmojiKind::Standard
    };

    Some((
        end,
        EmojiCluster {
            text: slice.to_owned(),
            twemoji_id: to_twemoji_id(slice),
            kind,
            skin_tone,
        },
    ))
}

/// 若给定文本整体（允许末尾空白）是一个独立的 Emoji 簇，则解析并返回 `Some(EmojiCluster)`。
pub fn parse_emoji_cluster(s: &str) -> Option<EmojiCluster> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (consumed, cluster) = consume_emoji_cluster(trimmed)?;
    if consumed == trimmed.len() {
        Some(cluster)
    } else {
        None
    }
}

/// 扫描任意文本中的全部 Emoji 簇，返回 `(字节范围, EmojiCluster)` 列表。
#[allow(dead_code)]
pub fn scan_emoji_clusters(s: &str) -> Vec<(Range<usize>, EmojiCluster)> {
    let mut results = Vec::new();
    let mut offset = 0;
    while offset < s.len() {
        if let Some((len, cluster)) = consume_emoji_cluster(&s[offset..]) {
            results.push((offset..offset + len, cluster));
            offset += len;
        } else if let Some(ch) = s[offset..].chars().next() {
            offset += ch.len_utf8();
        } else {
            break;
        }
    }
    results
}

/// 返回本地 Twemoji 资源缓存目录（优先 `NEBULATERM_TWEMOJI_DIR`，兼容回退 `AI_SSH_TWEMOJI_DIR`）。
pub fn default_twemoji_cache_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("NEBULATERM_TWEMOJI_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    if let Some(dir) = std::env::var_os("AI_SSH_TWEMOJI_DIR")
        && !dir.is_empty()
    {
        return Some(PathBuf::from(dir));
    }
    let root = std::env::var_os("LOCALAPPDATA").or_else(|| std::env::var_os("HOME"))?;
    let root_path = PathBuf::from(root);
    let primary = root_path.join("NebulaTerm").join("twemoji");
    if primary.exists() {
        return Some(primary);
    }
    let legacy = root_path.join("AI-SSH").join("twemoji");
    if legacy.exists() {
        return Some(legacy);
    }
    Some(primary)
}

enum CachedBitmap {
    PendingOrImage(Arc<Image>),
    Missing,
}

/// 离线安全的 Twemoji 资产缓存：缺失本地资源时不 panic、不阻塞 UI，平滑回退到内建彩色矢量渲染。
pub struct TwemojiCache {
    cache_dir: Option<PathBuf>,
    bitmaps: HashMap<String, CachedBitmap>,
}

impl Default for TwemojiCache {
    fn default() -> Self {
        Self::new(default_twemoji_cache_dir())
    }
}

impl TwemojiCache {
    pub fn new(cache_dir: Option<PathBuf>) -> Self {
        Self {
            cache_dir,
            bitmaps: HashMap::new(),
        }
    }

    #[allow(dead_code)]
    pub fn cache_dir(&self) -> Option<&Path> {
        self.cache_dir.as_deref()
    }

    fn get_cached_render_image(
        &mut self,
        twemoji_id: &str,
        window: &mut Window,
        cx: &mut App,
    ) -> Option<Arc<RenderImage>> {
        if !self.bitmaps.contains_key(twemoji_id) {
            let loaded = self.try_load_disk_image(twemoji_id);
            self.bitmaps.insert(
                twemoji_id.to_owned(),
                match loaded {
                    Some(img) => CachedBitmap::PendingOrImage(img),
                    None => CachedBitmap::Missing,
                },
            );
        }
        match self.bitmaps.get(twemoji_id)? {
            CachedBitmap::PendingOrImage(img) => Arc::clone(img).use_render_image(window, cx),
            CachedBitmap::Missing => None,
        }
    }

    fn try_load_disk_image(&self, twemoji_id: &str) -> Option<Arc<Image>> {
        let dir = self.cache_dir.as_ref()?;
        if !dir.is_dir() {
            return None;
        }
        for (ext, format) in [
            ("png", ImageFormat::Png),
            ("webp", ImageFormat::Webp),
            ("bmp", ImageFormat::Bmp),
        ] {
            let path = dir.join(format!("{twemoji_id}.{ext}"));
            if let Ok(bytes) = std::fs::read(&path)
                && !bytes.is_empty()
            {
                return Some(Arc::new(Image::from_bytes(format, bytes)));
            }
        }
        None
    }
}

/// 在终端 cell 边界内绘制彩色 Twemoji（优先本地缓存位图，缺失时使用离线彩色矢量/国旗回退）。
pub fn paint_twemoji(
    cluster: &EmojiCluster,
    cell_bounds: Bounds<Pixels>,
    fg: Hsla,
    cache: &mut TwemojiCache,
    window: &mut Window,
    cx: &mut App,
) {
    let icon_side = (cell_bounds.size.width.min(cell_bounds.size.height) * 0.86).max(px(6.));
    let icon_bounds = Bounds::new(
        point(
            cell_bounds.left() + (cell_bounds.size.width - icon_side) * 0.5,
            cell_bounds.top() + (cell_bounds.size.height - icon_side) * 0.5,
        ),
        size(icon_side, icon_side),
    );

    if let Some(render_img) = cache.get_cached_render_image(&cluster.twemoji_id, window, cx) {
        let _ = window.paint_image(icon_bounds, Corners::default(), render_img, 0, false);
        return;
    }

    match cluster.kind {
        EmojiKind::Flag => paint_flag_twemoji(cluster, icon_bounds, window),
        EmojiKind::Keycap => paint_keycap_twemoji(cluster, icon_bounds, window, cx),
        _ => paint_vector_twemoji(cluster, icon_bounds, fg, window, cx),
    }
}

fn regional_code(cluster: &EmojiCluster) -> Option<[char; 2]> {
    let mut iter = cluster
        .text
        .chars()
        .filter(|ch| is_regional_indicator(*ch))
        .map(|ch| {
            let offset = (ch as u32).saturating_sub(0x1F1E6);
            char::from_u32(b'A' as u32 + offset).unwrap_or('?')
        });
    Some([iter.next()?, iter.next()?])
}

/// 为国旗区域指示符绘制高识别度彩色国旗矢量图案。
fn paint_flag_twemoji(cluster: &EmojiCluster, bounds: Bounds<Pixels>, window: &mut Window) {
    let h = bounds.size.height * 0.72;
    let flag_bounds = Bounds::new(
        point(bounds.left(), bounds.top() + (bounds.size.height - h) * 0.5),
        size(bounds.size.width, h),
    );
    let code = regional_code(cluster).unwrap_or(['?', '?']);
    let code_str: String = code.into_iter().collect();

    let corner = px(2.);
    match code_str.as_str() {
        "CN" => {
            window.paint_quad(
                fill(flag_bounds, rgb(0xDE2910))
                    .corner_radii(corner)
                    .border_widths(px(0.6))
                    .border_color(rgb(0x3a3d4a)),
            );
            let star = Bounds::new(
                flag_bounds.origin + point(flag_bounds.size.width * 0.14, h * 0.18),
                size(h * 0.28, h * 0.28),
            );
            window.paint_quad(fill(star, rgb(0xFFDE00)).corner_radii(h * 0.14));
        }
        "US" => {
            window.paint_quad(fill(flag_bounds, rgb(0xFFFFFF)).corner_radii(corner));
            for i in 0..5 {
                if i % 2 == 0 {
                    let stripe = Bounds::new(
                        point(flag_bounds.left(), flag_bounds.top() + h * (i as f32 / 5.0)),
                        size(flag_bounds.size.width, h / 5.0),
                    );
                    window.paint_quad(fill(stripe, rgb(0xB22234)));
                }
            }
            let canton = Bounds::new(
                flag_bounds.origin,
                size(flag_bounds.size.width * 0.45, h * 0.55),
            );
            window.paint_quad(fill(canton, rgb(0x3C3B6E)));
        }
        "JP" => {
            window.paint_quad(
                fill(flag_bounds, rgb(0xF8F9FA))
                    .corner_radii(corner)
                    .border_widths(px(0.6))
                    .border_color(rgb(0x4a4d5c)),
            );
            let r = h * 0.52;
            let sun = Bounds::new(
                point(
                    flag_bounds.left() + (flag_bounds.size.width - r) * 0.5,
                    flag_bounds.top() + (h - r) * 0.5,
                ),
                size(r, r),
            );
            window.paint_quad(fill(sun, rgb(0xBC002D)).corner_radii(r * 0.5));
        }
        "DE" => {
            paint_h_triband(
                flag_bounds,
                rgb(0x1B1B1B),
                rgb(0xDD0000),
                rgb(0xFFCE00),
                window,
            );
        }
        "FR" => {
            paint_v_triband(
                flag_bounds,
                rgb(0x0055A4),
                rgb(0xFFFFFF),
                rgb(0xEF4135),
                window,
            );
        }
        "IT" => {
            paint_v_triband(
                flag_bounds,
                rgb(0x009246),
                rgb(0xFFFFFF),
                rgb(0xCE2B37),
                window,
            );
        }
        "RU" => {
            paint_h_triband(
                flag_bounds,
                rgb(0xFFFFFF),
                rgb(0x0039A6),
                rgb(0xD52B1E),
                window,
            );
        }
        "GB" => {
            window.paint_quad(fill(flag_bounds, rgb(0x012169)).corner_radii(corner));
            let v = Bounds::new(
                point(
                    flag_bounds.left() + flag_bounds.size.width * 0.4,
                    flag_bounds.top(),
                ),
                size(flag_bounds.size.width * 0.2, h),
            );
            let hb = Bounds::new(
                point(flag_bounds.left(), flag_bounds.top() + h * 0.38),
                size(flag_bounds.size.width, h * 0.24),
            );
            window.paint_quad(fill(v, rgb(0xC8102E)));
            window.paint_quad(fill(hb, rgb(0xC8102E)));
        }
        "KR" => {
            window.paint_quad(fill(flag_bounds, rgb(0xF8F9FA)).corner_radii(corner));
            let r = h * 0.48;
            let top_c = Bounds::new(
                point(
                    flag_bounds.left() + (flag_bounds.size.width - r) * 0.5,
                    flag_bounds.top() + (h - r) * 0.5,
                ),
                size(r, r * 0.5),
            );
            let bot_c = Bounds::new(point(top_c.left(), top_c.top() + r * 0.5), size(r, r * 0.5));
            window.paint_quad(fill(top_c, rgb(0xCD2E3A)));
            window.paint_quad(fill(bot_c, rgb(0x0047A0)));
        }
        _ => {
            // 确定性双色/三色旗帜回退
            let palette = [0x3B82F6, 0x10B981, 0xF59E0B, 0xEF4444, 0x8B5CF6, 0x06B6D4];
            let c1 = palette[(code[0] as usize) % palette.len()];
            let c2 = palette[(code[1] as usize + 2) % palette.len()];
            paint_h_triband(flag_bounds, rgb(c1), rgb(0xF3F4F6), rgb(c2), window);
        }
    }
}

fn paint_h_triband(
    bounds: Bounds<Pixels>,
    top: impl Into<Hsla>,
    mid: impl Into<Hsla>,
    bot: impl Into<Hsla>,
    window: &mut Window,
) {
    let h = bounds.size.height / 3.0;
    window.paint_quad(fill(
        Bounds::new(bounds.origin, size(bounds.size.width, h)),
        top.into(),
    ));
    window.paint_quad(fill(
        Bounds::new(
            point(bounds.left(), bounds.top() + h),
            size(bounds.size.width, h),
        ),
        mid.into(),
    ));
    window.paint_quad(fill(
        Bounds::new(
            point(bounds.left(), bounds.top() + h * 2.0),
            size(bounds.size.width, h),
        ),
        bot.into(),
    ));
}

fn paint_v_triband(
    bounds: Bounds<Pixels>,
    left: impl Into<Hsla>,
    mid: impl Into<Hsla>,
    right: impl Into<Hsla>,
    window: &mut Window,
) {
    let w = bounds.size.width / 3.0;
    window.paint_quad(fill(
        Bounds::new(bounds.origin, size(w, bounds.size.height)),
        left.into(),
    ));
    window.paint_quad(fill(
        Bounds::new(
            point(bounds.left() + w, bounds.top()),
            size(w, bounds.size.height),
        ),
        mid.into(),
    ));
    window.paint_quad(fill(
        Bounds::new(
            point(bounds.left() + w * 2.0, bounds.top()),
            size(w, bounds.size.height),
        ),
        right.into(),
    ));
}

fn paint_keycap_twemoji(
    cluster: &EmojiCluster,
    bounds: Bounds<Pixels>,
    window: &mut Window,
    cx: &mut App,
) {
    window.paint_quad(
        fill(bounds, rgb(0x3B88C3))
            .corner_radii(px(3.))
            .border_widths(px(0.8))
            .border_color(rgb(0x55ACEE)),
    );
    let label = cluster.text.chars().next().unwrap_or('#').to_string();
    let font_size = (bounds.size.height * 0.72).max(px(8.));
    let run = gpui::TextRun {
        len: label.len(),
        font: gpui::font("Consolas"),
        color: rgb(0xFFFFFF).into(),
        background_color: None,
        strikethrough: None,
        underline: None,
    };
    let line = window
        .text_system()
        .shape_line(label.into(), font_size, &[run], None);
    let tx = bounds.left() + (bounds.size.width - line.width).max(px(0.)) * 0.5;
    let ty = bounds.top() + (bounds.size.height - (line.ascent + line.descent)).max(px(0.)) * 0.5;
    let _ = line.paint(point(tx, ty), bounds.size.height, window, cx);
}

/// 按 Twemoji 色板渲染常见表情/状态符号的离线彩色矢量徽章与字体轮廓。
fn paint_vector_twemoji(
    cluster: &EmojiCluster,
    bounds: Bounds<Pixels>,
    fg: Hsla,
    window: &mut Window,
    cx: &mut App,
) {
    let first = cluster.text.chars().next().unwrap_or(' ');
    let cp = first as u32;

    // 1. 专属高精度矢量常用符号（对号/叉号/警告/心形/圆点）
    if matches!(cp, 0x2705 | 0x2714) {
        window.paint_quad(fill(bounds, rgb(0x77B255)).corner_radii(px(3.)));
        let mut pb = PathBuilder::stroke(px(1.8));
        pb.move_to(point(
            bounds.left() + bounds.size.width * 0.22,
            bounds.top() + bounds.size.height * 0.52,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.44,
            bounds.top() + bounds.size.height * 0.74,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.78,
            bounds.top() + bounds.size.height * 0.28,
        ));
        if let Ok(path) = pb.build() {
            window.paint_path(path, rgb(0xFFFFFF));
        }
        return;
    }
    if matches!(cp, 0x274C | 0x274E | 0x2716) {
        let bg = if cp == 0x274E { 0x77B255 } else { 0xDD2E44 };
        window.paint_quad(fill(bounds, rgb(bg)).corner_radii(bounds.size.width * 0.5));
        let mut pb = PathBuilder::stroke(px(1.7));
        pb.move_to(point(
            bounds.left() + bounds.size.width * 0.28,
            bounds.top() + bounds.size.height * 0.28,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.72,
            bounds.top() + bounds.size.height * 0.72,
        ));
        pb.move_to(point(
            bounds.left() + bounds.size.width * 0.72,
            bounds.top() + bounds.size.height * 0.28,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.28,
            bounds.top() + bounds.size.height * 0.72,
        ));
        if let Ok(path) = pb.build() {
            window.paint_path(path, rgb(0xFFFFFF));
        }
        return;
    }
    if cp == 0x26A0 {
        let mut pb = PathBuilder::fill();
        pb.move_to(point(
            bounds.left() + bounds.size.width * 0.5,
            bounds.top() + bounds.size.height * 0.1,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.92,
            bounds.top() + bounds.size.height * 0.88,
        ));
        pb.line_to(point(
            bounds.left() + bounds.size.width * 0.08,
            bounds.top() + bounds.size.height * 0.88,
        ));
        pb.close();
        if let Ok(path) = pb.build() {
            window.paint_path(path, rgb(0xFFCC4D));
        }
        let stem = Bounds::new(
            point(
                bounds.left() + bounds.size.width * 0.44,
                bounds.top() + bounds.size.height * 0.36,
            ),
            size(bounds.size.width * 0.12, bounds.size.height * 0.28),
        );
        let dot = Bounds::new(
            point(
                bounds.left() + bounds.size.width * 0.44,
                bounds.top() + bounds.size.height * 0.70,
            ),
            size(bounds.size.width * 0.12, bounds.size.height * 0.12),
        );
        window.paint_quad(fill(stem, rgb(0x231F20)));
        window.paint_quad(fill(dot, rgb(0x231F20)).corner_radii(px(2.)));
        return;
    }
    if matches!(cp, 0x2764 | 0x1F499 | 0x1F49A | 0x1F49B | 0x1F49C | 0x1F9E1) {
        let heart_hex = match cp {
            0x1F499 => 0x55ACEE,
            0x1F49A => 0x77B255,
            0x1F49B => 0xFFCC4D,
            0x1F49C => 0xAA8ED6,
            0x1F9E1 => 0xF4900C,
            _ => 0xDD2E44,
        };
        let mut pb = PathBuilder::fill();
        let w = bounds.size.width;
        let h = bounds.size.height;
        let ox = bounds.left();
        let oy = bounds.top();
        pb.move_to(point(ox + w * 0.5, oy + h * 0.86));
        pb.cubic_bezier_to(
            point(ox + w * 0.08, oy + h * 0.38),
            point(ox + w * 0.16, oy + h * 0.68),
            point(ox + w * 0.06, oy + h * 0.54),
        );
        pb.cubic_bezier_to(
            point(ox + w * 0.5, oy + h * 0.28),
            point(ox + w * 0.10, oy + h * 0.12),
            point(ox + w * 0.44, oy + h * 0.12),
        );
        pb.cubic_bezier_to(
            point(ox + w * 0.92, oy + h * 0.38),
            point(ox + w * 0.56, oy + h * 0.12),
            point(ox + w * 0.90, oy + h * 0.12),
        );
        pb.cubic_bezier_to(
            point(ox + w * 0.5, oy + h * 0.86),
            point(ox + w * 0.94, oy + h * 0.54),
            point(ox + w * 0.84, oy + h * 0.68),
        );
        pb.close();
        if let Ok(path) = pb.build() {
            window.paint_path(path, rgb(heart_hex));
        }
        return;
    }

    // 2. 通用 Twemoji 色彩圆盘 + 系统 Emoji 字形叠加（支持肤色与 ZWJ 类别色）
    let badge_hex = if let Some(tone) = cluster.skin_tone {
        tone.color_hex()
    } else if matches!(cp, 0x1F600..=0x1F64F | 0x1F910..=0x1F92F | 0x1F970..=0x1F97A) {
        0xFFCC4D
    } else if matches!(cp, 0x1F525 | 0x1F4A5 | 0x26A1) {
        0xF4900C
    } else if matches!(cp, 0x1F680..=0x1F6FF | 0x1F4BB | 0x1F4A1) {
        0x55ACEE
    } else if matches!(cp, 0x1F331..=0x1F34F | 0x1F7E2) {
        0x77B255
    } else if matches!(cp, 0x1F534 | 0x1F6D1 | 0x1F48E) {
        0xDD2E44
    } else if cluster.kind == EmojiKind::Zwj {
        0xAA8ED6
    } else {
        0xFFAC33
    };

    let bg_hsla: Hsla = rgb(badge_hex).into();
    window.paint_quad(
        fill(bounds, bg_hsla.opacity(0.28))
            .corner_radii(bounds.size.width * 0.5)
            .border_widths(px(0.8))
            .border_color(bg_hsla.opacity(0.75)),
    );

    // 笑脸类补充 Twemoji 眼睛与微笑细节
    if matches!(cp, 0x1F600..=0x1F60F | 0x1F642 | 0x1F970) {
        window.paint_quad(fill(bounds, rgb(0xFFCC4D)).corner_radii(bounds.size.width * 0.5));
        let eye_size = (bounds.size.width * 0.13).max(px(1.5));
        let left_eye = Bounds::new(
            point(
                bounds.left() + bounds.size.width * 0.30,
                bounds.top() + bounds.size.height * 0.34,
            ),
            size(eye_size, eye_size * 1.2),
        );
        let right_eye = Bounds::new(
            point(
                bounds.left() + bounds.size.width * 0.57,
                bounds.top() + bounds.size.height * 0.34,
            ),
            size(eye_size, eye_size * 1.2),
        );
        window.paint_quad(fill(left_eye, rgb(0x664500)).corner_radii(eye_size));
        window.paint_quad(fill(right_eye, rgb(0x664500)).corner_radii(eye_size));
        let mut pb = PathBuilder::stroke(px(1.3));
        pb.move_to(point(
            bounds.left() + bounds.size.width * 0.28,
            bounds.top() + bounds.size.height * 0.62,
        ));
        pb.curve_to(
            point(
                bounds.left() + bounds.size.width * 0.72,
                bounds.top() + bounds.size.height * 0.62,
            ),
            point(
                bounds.left() + bounds.size.width * 0.50,
                bounds.top() + bounds.size.height * 0.84,
            ),
        );
        if let Ok(path) = pb.build() {
            window.paint_path(path, rgb(0x664500));
        }
        return;
    }

    // 使用系统 Emoji 字体渲染清晰前景轮廓，确保各种字符均可辨识且不崩溃
    let font_size = (bounds.size.height * 0.78).max(px(8.));
    let glyph_color = if cluster.skin_tone.is_some() {
        bg_hsla
    } else {
        fg
    };
    let run = gpui::TextRun {
        len: cluster.text.len(),
        font: gpui::font("Segoe UI Emoji"),
        color: glyph_color,
        background_color: None,
        strikethrough: None,
        underline: None,
    };
    let line =
        window
            .text_system()
            .shape_line(cluster.text.clone().into(), font_size, &[run], None);
    let tx = bounds.left() + (bounds.size.width - line.width).max(px(0.)) * 0.5;
    let ty = bounds.top() + (bounds.size.height - (line.ascent + line.descent)).max(px(0.)) * 0.5;
    let _ = line.paint(point(tx, ty), bounds.size.height, window, cx);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_and_fe0f_emoji_to_canonical_twemoji_ids() {
        let grin = parse_emoji_cluster("😀").expect("standard emoji");
        assert_eq!(grin.twemoji_id, "1f600");
        assert_eq!(grin.kind, EmojiKind::Standard);
        assert_eq!(grin.skin_tone, None);

        let heart = parse_emoji_cluster("❤️").expect("heart with FE0F");
        assert_eq!(heart.twemoji_id, "2764");
        assert_eq!(heart.kind, EmojiKind::Standard);

        let rocket = parse_emoji_cluster("🚀 ").expect("rocket with trailing space");
        assert_eq!(rocket.twemoji_id, "1f680");
    }

    #[test]
    fn parses_skin_tone_modifiers_and_zwj_sequences() {
        let thumb_medium = parse_emoji_cluster("👍🏽").expect("skin tone thumb");
        assert_eq!(thumb_medium.twemoji_id, "1f44d-1f3fd");
        assert_eq!(thumb_medium.kind, EmojiKind::SkinTone);
        assert_eq!(thumb_medium.skin_tone, Some(SkinTone::Medium));

        let family = parse_emoji_cluster("👨‍👩‍👧‍👦").expect("family ZWJ");
        assert_eq!(family.twemoji_id, "1f468-200d-1f469-200d-1f467-200d-1f466");
        assert_eq!(family.kind, EmojiKind::Zwj);

        let tech_woman = parse_emoji_cluster("👩🏽‍💻").expect("skin tone + ZWJ");
        assert_eq!(tech_woman.twemoji_id, "1f469-1f3fd-200d-1f4bb");
        assert_eq!(tech_woman.kind, EmojiKind::Zwj);
        assert_eq!(tech_woman.skin_tone, Some(SkinTone::Medium));

        let rainbow_flag = parse_emoji_cluster("🏳️‍🌈").expect("ZWJ with FE0F");
        assert_eq!(rainbow_flag.twemoji_id, "1f3f3-fe0f-200d-1f308");
        assert_eq!(rainbow_flag.kind, EmojiKind::Zwj);
    }

    #[test]
    fn parses_regional_indicator_flags_and_keycaps() {
        let cn = parse_emoji_cluster("🇨🇳").expect("China flag");
        assert_eq!(cn.twemoji_id, "1f1e8-1f1f3");
        assert_eq!(cn.kind, EmojiKind::Flag);

        let us = parse_emoji_cluster("🇺🇸").expect("US flag");
        assert_eq!(us.twemoji_id, "1f1fa-1f1f8");
        assert_eq!(us.kind, EmojiKind::Flag);

        let keycap = parse_emoji_cluster("1️⃣").expect("keycap 1");
        assert_eq!(keycap.twemoji_id, "31-20e3");
        assert_eq!(keycap.kind, EmojiKind::Keycap);
    }

    #[test]
    fn scans_mixed_strings_and_ignores_plain_ascii() {
        assert!(parse_emoji_cluster("A").is_none());
        assert!(parse_emoji_cluster("hello").is_none());
        assert!(parse_emoji_cluster("™").is_none());

        let found = scan_emoji_clusters("deploy 🚀 to 🇨🇳 ok 👍🏿!");
        assert_eq!(found.len(), 3);
        assert_eq!(found[0].1.twemoji_id, "1f680");
        assert_eq!(found[1].1.twemoji_id, "1f1e8-1f1f3");
        assert_eq!(found[2].1.twemoji_id, "1f44d-1f3ff");
    }

    #[test]
    fn offline_cache_never_panics_when_asset_missing() {
        let mut cache = TwemojiCache::new(Some(PathBuf::from("Z:/definitely/nonexistent/twemoji")));
        assert!(cache.try_load_disk_image("1f680").is_none());
        assert!(cache.try_load_disk_image("1f1e8-1f1f3").is_none());
        // Cache map gracefully records misses
        cache.bitmaps.insert("1f680".into(), CachedBitmap::Missing);
        assert!(matches!(
            cache.bitmaps.get("1f680"),
            Some(CachedBitmap::Missing)
        ));
    }
}
