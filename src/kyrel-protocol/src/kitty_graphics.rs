//! Kitty Graphics Protocol (`APC G <key>=<value>,...;<base64 payload> ST`) parser & bounded store.
//!
//! Enables zero-install inline charts, test plots, and architecture diagrams inside Kyrel's
//! native Metal (`MTKView`) and Vulkan/GLES3 (`SurfaceView`) terminal renderers while enforcing
//! strict mobile memory caps.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};

/// Maximum decoded/base64 image payload per Kitty graphics image (8 MiB).
pub const MAX_KITTY_GRAPHICS_IMAGE_BYTES: usize = 8 * 1024 * 1024;
/// Maximum simultaneously retained Kitty inline images per terminal session.
pub const MAX_KITTY_GRAPHICS_IMAGES: usize = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KittyGraphicsAction {
    Transmit,
    TransmitAndDisplay,
    Put,
    Delete,
    Query,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KittyGraphicsFormat {
    Rgb24,
    Rgba32,
    Png,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KittyGraphicsCommand {
    pub action: KittyGraphicsAction,
    pub format: KittyGraphicsFormat,
    pub image_id: Option<u32>,
    pub placement_id: Option<u32>,
    pub pixel_width: Option<u32>,
    pub pixel_height: Option<u32>,
    pub cols: Option<u16>,
    pub rows: Option<u16>,
    pub more_chunks: bool,
    pub quiet: u8,
    pub delete_target: Option<char>,
    pub payload_b64: String,
}

/// Parses the body of an APC sequence after `ESC _`. Returns `None` if it is not a
/// Kitty graphics sequence (`G...`).
pub fn parse_kitty_graphics_apc(apc_body: &str) -> Option<KittyGraphicsCommand> {
    let rest = apc_body.strip_prefix('G')?;
    let (control, payload) = match rest.split_once(';') {
        Some((c, p)) => (c, p),
        None => (rest, ""),
    };

    if payload.len() > MAX_KITTY_GRAPHICS_IMAGE_BYTES {
        return None;
    }

    let mut action = KittyGraphicsAction::Transmit;
    let mut format = KittyGraphicsFormat::Rgba32;
    let mut image_id = None;
    let mut placement_id = None;
    let mut pixel_width = None;
    let mut pixel_height = None;
    let mut cols = None;
    let mut rows = None;
    let mut more_chunks = false;
    let mut quiet = 0u8;
    let mut delete_target = None;

    for pair in control.split(',') {
        let pair = pair.trim();
        if pair.is_empty() {
            continue;
        }
        let Some((k, v)) = pair.split_once('=') else {
            continue;
        };
        match k.trim() {
            "a" => {
                action = match v.trim() {
                    "t" => KittyGraphicsAction::Transmit,
                    "T" => KittyGraphicsAction::TransmitAndDisplay,
                    "p" => KittyGraphicsAction::Put,
                    "d" => KittyGraphicsAction::Delete,
                    "q" => KittyGraphicsAction::Query,
                    _ => action,
                };
            }
            "f" => {
                format = match v.trim() {
                    "24" => KittyGraphicsFormat::Rgb24,
                    "32" => KittyGraphicsFormat::Rgba32,
                    "100" => KittyGraphicsFormat::Png,
                    _ => format,
                };
            }
            "i" => image_id = v.trim().parse::<u32>().ok().filter(|&id| id > 0),
            "p" => placement_id = v.trim().parse::<u32>().ok().filter(|&id| id > 0),
            "s" => pixel_width = v.trim().parse::<u32>().ok(),
            "v" => pixel_height = v.trim().parse::<u32>().ok(),
            "c" => cols = v.trim().parse::<u16>().ok().filter(|&c| c > 0),
            "r" => rows = v.trim().parse::<u16>().ok().filter(|&r| r > 0),
            "m" => more_chunks = v.trim() == "1",
            "q" => quiet = v.trim().parse::<u8>().unwrap_or(0),
            "d" => delete_target = v.trim().chars().next(),
            _ => {}
        }
    }

    Some(KittyGraphicsCommand {
        action,
        format,
        image_id,
        placement_id,
        pixel_width,
        pixel_height,
        cols,
        rows,
        more_chunks,
        quiet,
        delete_target,
        payload_b64: payload.trim().to_string(),
    })
}

/// Active inline image placement anchored to an absolute terminal row & column.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InlineImagePlacement {
    pub image_id: u32,
    pub placement_id: u32,
    pub anchor_abs_row: u64,
    pub anchor_col: u16,
    pub cols: u16,
    pub rows: u16,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub format: KittyGraphicsFormat,
    pub payload_b64: String,
}

#[derive(Debug, Clone)]
struct StoredImage {
    format: KittyGraphicsFormat,
    pixel_width: u32,
    pixel_height: u32,
    payload_b64: String,
}

#[derive(Debug, Clone)]
struct PendingTransfer {
    image_id: u32,
    placement_id: u32,
    action: KittyGraphicsAction,
    format: KittyGraphicsFormat,
    pixel_width: u32,
    pixel_height: u32,
    cols: u16,
    rows: u16,
    quiet: u8,
    payload_b64: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KittyGraphicsOutcome {
    pub placement: Option<InlineImagePlacement>,
    pub response: Option<Vec<u8>>,
    pub deleted_all: bool,
}

/// Bounded in-memory Kitty graphics image & placement manager for a single terminal session.
#[derive(Debug, Default)]
pub struct KittyGraphicsStore {
    next_image_id: u32,
    next_placement_id: u32,
    images: BTreeMap<u32, StoredImage>,
    image_lru: VecDeque<u32>,
    placements: Vec<InlineImagePlacement>,
    pending_transfer: Option<PendingTransfer>,
}

impl KittyGraphicsStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn placements(&self) -> &[InlineImagePlacement] {
        &self.placements
    }

    pub fn clear(&mut self) {
        self.images.clear();
        self.image_lru.clear();
        self.placements.clear();
        self.pending_transfer = None;
    }

    pub fn handle_command(
        &mut self,
        cmd: KittyGraphicsCommand,
        cursor_abs_row: u64,
        cursor_col: u16,
    ) -> KittyGraphicsOutcome {
        // Continuation chunk for an in-flight multi-chunk transmission.
        if let Some(mut pending) = self.pending_transfer.take() {
            if pending.payload_b64.len() + cmd.payload_b64.len() <= MAX_KITTY_GRAPHICS_IMAGE_BYTES {
                pending.payload_b64.push_str(&cmd.payload_b64);
            }
            if cmd.more_chunks {
                self.pending_transfer = Some(pending);
                return KittyGraphicsOutcome {
                    placement: None,
                    response: None,
                    deleted_all: false,
                };
            }
            return self.finalize_transfer(pending, cursor_abs_row, cursor_col);
        }

        match cmd.action {
            KittyGraphicsAction::Delete => {
                let target = cmd.delete_target.unwrap_or('a');
                if matches!(target, 'a' | 'A') {
                    self.clear();
                    return KittyGraphicsOutcome {
                        placement: None,
                        response: None,
                        deleted_all: true,
                    };
                }
                if let Some(id) = cmd.image_id {
                    self.placements.retain(|p| p.image_id != id);
                    if target == 'I' {
                        self.images.remove(&id);
                    }
                }
                KittyGraphicsOutcome {
                    placement: None,
                    response: None,
                    deleted_all: false,
                }
            }
            KittyGraphicsAction::Query => {
                let id = cmd.image_id.unwrap_or(1);
                let resp = if cmd.quiet == 0 {
                    Some(format!("\x1b_Gi={id};OK\x1b\\").into_bytes())
                } else {
                    None
                };
                KittyGraphicsOutcome {
                    placement: None,
                    response: resp,
                    deleted_all: false,
                }
            }
            KittyGraphicsAction::Put => {
                let Some(id) = cmd.image_id else {
                    return KittyGraphicsOutcome {
                        placement: None,
                        response: None,
                        deleted_all: false,
                    };
                };
                let Some(img) = self.images.get(&id).cloned() else {
                    let resp = if cmd.quiet < 2 {
                        Some(format!("\x1b_Gi={id};ENOENT:image not found\x1b\\").into_bytes())
                    } else {
                        None
                    };
                    return KittyGraphicsOutcome {
                        placement: None,
                        response: resp,
                        deleted_all: false,
                    };
                };
                let placement_id = cmd
                    .placement_id
                    .unwrap_or_else(|| self.alloc_placement_id());
                let placement = self.insert_placement(
                    id,
                    placement_id,
                    cursor_abs_row,
                    cursor_col,
                    cmd.cols.unwrap_or(12),
                    cmd.rows.unwrap_or(6),
                    &img,
                );
                let resp = if cmd.quiet == 0 {
                    Some(format!("\x1b_Gi={id};OK\x1b\\").into_bytes())
                } else {
                    None
                };
                KittyGraphicsOutcome {
                    placement: Some(placement),
                    response: resp,
                    deleted_all: false,
                }
            }
            KittyGraphicsAction::Transmit | KittyGraphicsAction::TransmitAndDisplay => {
                let image_id = cmd.image_id.unwrap_or_else(|| self.alloc_image_id());
                let placement_id = cmd
                    .placement_id
                    .unwrap_or_else(|| self.alloc_placement_id());
                let transfer = PendingTransfer {
                    image_id,
                    placement_id,
                    action: cmd.action,
                    format: cmd.format,
                    pixel_width: cmd.pixel_width.unwrap_or(0),
                    pixel_height: cmd.pixel_height.unwrap_or(0),
                    cols: cmd.cols.unwrap_or(12),
                    rows: cmd.rows.unwrap_or(6),
                    quiet: cmd.quiet,
                    payload_b64: cmd.payload_b64,
                };
                if cmd.more_chunks {
                    self.pending_transfer = Some(transfer);
                    KittyGraphicsOutcome {
                        placement: None,
                        response: None,
                        deleted_all: false,
                    }
                } else {
                    self.finalize_transfer(transfer, cursor_abs_row, cursor_col)
                }
            }
        }
    }

    fn finalize_transfer(
        &mut self,
        transfer: PendingTransfer,
        cursor_abs_row: u64,
        cursor_col: u16,
    ) -> KittyGraphicsOutcome {
        let stored = StoredImage {
            format: transfer.format,
            pixel_width: transfer.pixel_width,
            pixel_height: transfer.pixel_height,
            payload_b64: transfer.payload_b64,
        };
        self.insert_image(transfer.image_id, stored.clone());

        let placement = if transfer.action == KittyGraphicsAction::TransmitAndDisplay {
            Some(self.insert_placement(
                transfer.image_id,
                transfer.placement_id,
                cursor_abs_row,
                cursor_col,
                transfer.cols,
                transfer.rows,
                &stored,
            ))
        } else {
            None
        };

        let response = if transfer.quiet == 0 {
            Some(format!("\x1b_Gi={};OK\x1b\\", transfer.image_id).into_bytes())
        } else {
            None
        };

        KittyGraphicsOutcome {
            placement,
            response,
            deleted_all: false,
        }
    }

    fn insert_image(&mut self, image_id: u32, image: StoredImage) {
        self.images.insert(image_id, image);
        self.image_lru.retain(|&id| id != image_id);
        self.image_lru.push_back(image_id);
        while self.image_lru.len() > MAX_KITTY_GRAPHICS_IMAGES {
            if let Some(evicted) = self.image_lru.pop_front() {
                self.images.remove(&evicted);
                self.placements.retain(|p| p.image_id != evicted);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn insert_placement(
        &mut self,
        image_id: u32,
        placement_id: u32,
        anchor_abs_row: u64,
        anchor_col: u16,
        cols: u16,
        rows: u16,
        img: &StoredImage,
    ) -> InlineImagePlacement {
        let placement = InlineImagePlacement {
            image_id,
            placement_id,
            anchor_abs_row,
            anchor_col,
            cols: cols.max(1),
            rows: rows.max(1),
            pixel_width: img.pixel_width,
            pixel_height: img.pixel_height,
            format: img.format,
            payload_b64: img.payload_b64.clone(),
        };
        self.placements
            .retain(|p| !(p.image_id == image_id && p.placement_id == placement_id));
        self.placements.push(placement.clone());
        if self.placements.len() > MAX_KITTY_GRAPHICS_IMAGES * 2 {
            self.placements.remove(0);
        }
        placement
    }

    fn alloc_image_id(&mut self) -> u32 {
        self.next_image_id = self.next_image_id.saturating_add(1).max(1);
        self.next_image_id
    }

    fn alloc_placement_id(&mut self) -> u32 {
        self.next_placement_id = self.next_placement_id.saturating_add(1).max(1);
        self.next_placement_id
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_reassembles_chunked_kitty_png_graphics() {
        let mut store = KittyGraphicsStore::new();
        let c1 = parse_kitty_graphics_apc("Ga=T,f=100,i=7,c=20,r=8,m=1;iVBORw0K").unwrap();
        let out1 = store.handle_command(c1, 4, 2);
        assert!(out1.placement.is_none());
        assert!(out1.response.is_none());

        let c2 = parse_kitty_graphics_apc("Gm=0;GgAAAANS").unwrap();
        let out2 = store.handle_command(c2, 4, 2);
        let p = out2
            .placement
            .expect("final chunk should produce placement");
        assert_eq!(p.image_id, 7);
        assert_eq!(p.cols, 20);
        assert_eq!(p.rows, 8);
        assert_eq!(p.format, KittyGraphicsFormat::Png);
        assert_eq!(p.payload_b64, "iVBORw0KGgAAAANS");
        assert_eq!(out2.response.as_deref(), Some(&b"\x1b_Gi=7;OK\x1b\\"[..]));
    }
}
