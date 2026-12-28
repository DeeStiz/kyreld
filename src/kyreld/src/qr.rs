//! Pure-Rust ISO/IEC 18004 QR code encoder (Byte mode, EC Level L, Versions 1..=40)
//! with crisp Unicode half-block UTF-8 terminal rendering.

/// Encoded square QR code matrix (`true` = dark module, `false` = light module).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrMatrix {
    pub version: u8,
    pub size: usize,
    modules: Vec<bool>,
}

impl QrMatrix {
    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Renders a crisp UTF-8 terminal QR code using half-block characters (`▀`, `▄`, `█`, ` `)
    /// with a 2-module light quiet zone so mobile cameras scan reliably on dark terminals.
    pub fn render_utf8(&self) -> String {
        let quiet = 2usize;
        let total = self.size + quiet * 2;
        let is_dark = |x: usize, y: usize| -> bool {
            if x < quiet || y < quiet || x >= quiet + self.size || y >= quiet + self.size {
                false
            } else {
                self.get(x - quiet, y - quiet)
            }
        };

        // Light background (inverted glyphs on dark terminals): light module = filled white block,
        // dark module = empty terminal background. Standard cameras scan inverted dark-on-light
        // modules cleanly when rendered with full bright foreground on dark terminal backgrounds.
        let mut out = String::with_capacity((total / 2 + 1) * (total * 3 + 2));
        let mut y = 0usize;
        while y < total {
            for x in 0..total {
                let top_light = !is_dark(x, y);
                let bot_light = if y + 1 < total {
                    !is_dark(x, y + 1)
                } else {
                    true
                };
                let ch = match (top_light, bot_light) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            if y + 2 < total {
                out.push('\n');
            }
            y += 2;
        }
        out
    }
}

/// ISO/IEC 18004 Table 9 parameters for Error Correction Level L across Versions 1..=40:
/// `(total_codewords, ec_cw_per_block, g1_blocks, g1_data_cw, g2_blocks, g2_data_cw)`.
const EC_L_SPECS: [(usize, usize, usize, usize, usize, usize); 40] = [
    (26, 7, 1, 19, 0, 0),        // V1
    (44, 10, 1, 34, 0, 0),       // V2
    (70, 15, 1, 55, 0, 0),       // V3
    (100, 20, 1, 80, 0, 0),      // V4
    (134, 26, 1, 108, 0, 0),     // V5
    (172, 18, 2, 68, 0, 0),      // V6
    (196, 20, 2, 78, 0, 0),      // V7
    (242, 24, 2, 97, 0, 0),      // V8
    (292, 30, 2, 116, 0, 0),     // V9
    (346, 18, 2, 68, 2, 69),     // V10
    (404, 20, 4, 81, 0, 0),      // V11
    (466, 24, 2, 92, 2, 93),     // V12
    (532, 26, 4, 107, 0, 0),     // V13
    (581, 30, 3, 115, 1, 116),   // V14
    (655, 22, 5, 87, 1, 88),     // V15
    (733, 24, 5, 98, 1, 99),     // V16
    (815, 28, 1, 107, 5, 108),   // V17
    (901, 30, 5, 120, 1, 121),   // V18
    (991, 28, 3, 113, 4, 114),   // V19
    (1085, 28, 3, 107, 5, 108),  // V20
    (1156, 28, 4, 116, 4, 117),  // V21
    (1258, 28, 2, 111, 7, 112),  // V22
    (1364, 30, 4, 121, 5, 122),  // V23
    (1474, 30, 6, 117, 4, 118),  // V24
    (1588, 26, 8, 106, 4, 107),  // V25
    (1706, 28, 10, 114, 2, 115), // V26
    (1828, 30, 8, 122, 4, 123),  // V27
    (1921, 30, 3, 117, 10, 118), // V28
    (2051, 30, 7, 116, 7, 117),  // V29
    (2185, 30, 5, 115, 10, 116), // V30
    (2323, 30, 13, 115, 3, 116), // V31
    (2465, 30, 17, 115, 0, 0),   // V32
    (2611, 30, 17, 115, 1, 116), // V33
    (2761, 30, 13, 115, 6, 116), // V34
    (2915, 30, 12, 121, 7, 122), // V35
    (3073, 30, 6, 121, 14, 122), // V36
    (3235, 30, 17, 122, 4, 123), // V37
    (3401, 30, 4, 122, 18, 123), // V38
    (3571, 30, 20, 117, 4, 118), // V39
    (3745, 30, 19, 118, 6, 119), // V40
];

/// Precomputed 15-bit format information words for Error Correction Level L (`01`), masks 0..=7.
const FORMAT_INFO_L: [u16; 8] = [
    0x77C4, 0x72F3, 0x7DAA, 0x789D, 0x662F, 0x6318, 0x6C41, 0x6976,
];

/// Encodes `data` into a valid ISO/IEC 18004 QR matrix (Byte mode, EC Level L).
pub fn encode_qr(data: &[u8]) -> Result<QrMatrix, String> {
    let version = select_version_l(data.len())?;
    let spec = EC_L_SPECS[(version - 1) as usize];
    let total_data_cw = spec.2 * spec.3 + spec.4 * spec.5;

    let data_codewords = build_byte_mode_codewords(data, version, total_data_cw);
    let interleaved = interleave_with_rs(&data_codewords, spec);

    let size = usize::from(version) * 4 + 17;
    let mut is_function = vec![false; size * size];
    let mut base_modules = vec![false; size * size];

    draw_function_patterns(version, size, &mut base_modules, &mut is_function);
    place_data_bits(size, &interleaved, &mut base_modules, &is_function);

    // Evaluate all 8 ISO/IEC 18004 mask patterns and pick the lowest penalty score.
    let mut best_modules = Vec::new();
    let mut best_penalty = u32::MAX;
    for mask in 0u8..8u8 {
        let mut candidate = base_modules.clone();
        apply_mask(size, mask, &mut candidate, &is_function);
        draw_format_bits(size, FORMAT_INFO_L[mask as usize], &mut candidate);
        let penalty = compute_penalty(size, &candidate);
        if penalty < best_penalty {
            best_penalty = penalty;
            best_modules = candidate;
        }
    }

    Ok(QrMatrix {
        version,
        size,
        modules: best_modules,
    })
}

/// Convenience helper returning a crisp UTF-8 half-block QR string for terminal output.
pub fn render_terminal_qr(payload: &str) -> Result<String, String> {
    Ok(encode_qr(payload.as_bytes())?.render_utf8())
}

fn select_version_l(byte_len: usize) -> Result<u8, String> {
    for (idx, spec) in EC_L_SPECS.iter().enumerate() {
        let version = (idx + 1) as u8;
        let data_cw = spec.2 * spec.3 + spec.4 * spec.5;
        let count_bits = if version <= 9 { 8 } else { 16 };
        let capacity_bits = data_cw * 8;
        let required_bits = 4 + count_bits + byte_len * 8;
        if required_bits <= capacity_bits {
            return Ok(version);
        }
    }
    Err(format!(
        "QR payload too large ({byte_len} bytes; max 2953 bytes for Version 40-L)"
    ))
}

fn build_byte_mode_codewords(data: &[u8], version: u8, total_data_cw: usize) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::with_capacity(total_data_cw * 8);
    let push_bits = |bits: &mut Vec<bool>, val: usize, count: usize| {
        for i in (0..count).rev() {
            bits.push(((val >> i) & 1) != 0);
        }
    };

    // Mode indicator: Byte mode = 0100
    push_bits(&mut bits, 0b0100, 4);
    let count_bits = if version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, data.len(), count_bits);
    for &b in data {
        push_bits(&mut bits, usize::from(b), 8);
    }

    let capacity_bits = total_data_cw * 8;
    let terminator = (capacity_bits - bits.len()).min(4);
    push_bits(&mut bits, 0, terminator);
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }

    let mut codewords = Vec::with_capacity(total_data_cw);
    for chunk in bits.as_chunks::<8>().0 {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        codewords.push(byte);
    }

    let mut pad_toggle = true;
    while codewords.len() < total_data_cw {
        codewords.push(if pad_toggle { 0xEC } else { 0x11 });
        pad_toggle = !pad_toggle;
    }
    codewords
}

fn interleave_with_rs(data_cw: &[u8], spec: (usize, usize, usize, usize, usize, usize)) -> Vec<u8> {
    let (_total_cw, ec_len, g1_blocks, g1_data, g2_blocks, g2_data) = spec;
    let generator = rs_generator_poly(ec_len);

    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(g1_blocks + g2_blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(g1_blocks + g2_blocks);

    let mut offset = 0usize;
    for _ in 0..g1_blocks {
        let blk = &data_cw[offset..offset + g1_data];
        offset += g1_data;
        ec_blocks.push(rs_remainder(blk, &generator));
        data_blocks.push(blk);
    }
    for _ in 0..g2_blocks {
        let blk = &data_cw[offset..offset + g2_data];
        offset += g2_data;
        ec_blocks.push(rs_remainder(blk, &generator));
        data_blocks.push(blk);
    }

    let max_data_len = g1_data.max(g2_data);
    let mut out = Vec::with_capacity(spec.0);
    for i in 0..max_data_len {
        for blk in &data_blocks {
            if i < blk.len() {
                out.push(blk[i]);
            }
        }
    }
    for i in 0..ec_len {
        for ec in &ec_blocks {
            out.push(ec[i]);
        }
    }
    out
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut acc = 0u8;
    while y != 0 {
        if (y & 1) != 0 {
            acc ^= x;
        }
        let carry = (x & 0x80) != 0;
        x <<= 1;
        if carry {
            x ^= 0x1D; // GF(256) primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        y >>= 1;
    }
    acc
}

fn rs_generator_poly(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 0x02);
    }
    poly
}

fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; generator.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        rem[generator.len() - 1] = 0;
        for (r, &g) in rem.iter_mut().zip(generator.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn set_function_module(
    size: usize,
    x: usize,
    y: usize,
    dark: bool,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    let idx = y * size + x;
    modules[idx] = dark;
    is_function[idx] = true;
}

fn draw_function_patterns(
    version: u8,
    size: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    // Timing patterns
    for i in 0..size {
        set_function_module(size, 6, i, i % 2 == 0, modules, is_function);
        set_function_module(size, i, 6, i % 2 == 0, modules, is_function);
    }

    // Three 7x7 finder patterns + 1-module separators
    draw_finder(size, 3, 3, modules, is_function);
    draw_finder(size, size - 4, 3, modules, is_function);
    draw_finder(size, 3, size - 4, modules, is_function);

    // Alignment patterns
    let align_pos = alignment_positions(version, size);
    let n = align_pos.len();
    for (i, &ay) in align_pos.iter().enumerate() {
        for (j, &ax) in align_pos.iter().enumerate() {
            let overlaps_finder =
                (i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0);
            if !overlaps_finder {
                draw_alignment(size, ax, ay, modules, is_function);
            }
        }
    }

    // Reserve format information areas (filled after mask selection)
    for i in 0..=8 {
        if i != 6 {
            set_function_module(size, 8, i, false, modules, is_function);
            set_function_module(size, i, 8, false, modules, is_function);
        }
    }
    for i in 0..8 {
        set_function_module(size, size - 1 - i, 8, false, modules, is_function);
        set_function_module(size, 8, size - 1 - i, false, modules, is_function);
    }
    // Fixed dark module
    set_function_module(size, 8, size - 8, true, modules, is_function);

    // Version information (Versions 7..=40)
    if version >= 7 {
        let bits = version_info_bits(version);
        for i in 0..18 {
            let dark = ((bits >> i) & 1) != 0;
            let a = size - 11 + (i % 3);
            let b = i / 3;
            set_function_module(size, a, b, dark, modules, is_function);
            set_function_module(size, b, a, dark, modules, is_function);
        }
    }
}

fn draw_finder(size: usize, cx: usize, cy: usize, modules: &mut [bool], is_function: &mut [bool]) {
    for dy in -4isize..=4 {
        for dx in -4isize..=4 {
            let x = cx as isize + dx;
            let y = cy as isize + dy;
            if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
                let dist = dx.abs().max(dy.abs());
                let dark = dist != 2 && dist != 4;
                set_function_module(size, x as usize, y as usize, dark, modules, is_function);
            }
        }
    }
}

fn draw_alignment(
    size: usize,
    cx: usize,
    cy: usize,
    modules: &mut [bool],
    is_function: &mut [bool],
) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dist = dx.abs().max(dy.abs());
            let dark = dist != 1;
            set_function_module(
                size,
                (cx as isize + dx) as usize,
                (cy as isize + dy) as usize,
                dark,
                modules,
                is_function,
            );
        }
    }
}

/// Computes ISO/IEC 18004 alignment pattern centers for any version 1..=40.
fn alignment_positions(version: u8, size: usize) -> Vec<usize> {
    if version == 1 {
        return Vec::new();
    }
    let num_align = usize::from(version) / 7 + 2;
    let step = if version == 32 {
        26
    } else {
        (usize::from(version) * 4 + num_align * 2 + 1) / (num_align * 2 - 2) * 2
    };
    let mut result = vec![6usize];
    let mut pos = size - 7;
    let mut tail = Vec::with_capacity(num_align - 1);
    for _ in 1..num_align {
        tail.push(pos);
        pos = pos.saturating_sub(step);
    }
    tail.reverse();
    result.extend(tail);
    result
}

fn version_info_bits(version: u8) -> u32 {
    let mut rem = u32::from(version);
    for _ in 0..12 {
        rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
    }
    (u32::from(version) << 12) | rem
}

fn place_data_bits(size: usize, codewords: &[u8], modules: &mut [bool], is_function: &[bool]) {
    let mut bit_idx = 0usize;
    let total_bits = codewords.len() * 8;
    let mut upward = true;
    let mut right = (size as isize) - 1;

    while right >= 1 {
        if right == 6 {
            right -= 1; // Skip vertical timing column
        }
        for vert in 0..size {
            let y = if upward { size - 1 - vert } else { vert };
            for dx in 0..2isize {
                let x = (right - dx) as usize;
                let idx = y * size + x;
                if !is_function[idx] {
                    let dark = if bit_idx < total_bits {
                        let cw = codewords[bit_idx / 8];
                        ((cw >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    modules[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }
}

fn apply_mask(size: usize, mask: u8, modules: &mut [bool], is_function: &[bool]) {
    for y in 0..size {
        for x in 0..size {
            let idx = y * size + x;
            if is_function[idx] {
                continue;
            }
            let invert = match mask {
                0 => (x + y).is_multiple_of(2),
                1 => y.is_multiple_of(2),
                2 => x.is_multiple_of(3),
                3 => (x + y).is_multiple_of(3),
                4 => ((y / 2) + (x / 3)).is_multiple_of(2),
                5 => (x * y) % 2 + (x * y) % 3 == 0,
                6 => ((x * y) % 2 + (x * y) % 3).is_multiple_of(2),
                7 => ((x + y) % 2 + (x * y) % 3).is_multiple_of(2),
                _ => false,
            };
            if invert {
                modules[idx] = !modules[idx];
            }
        }
    }
}

fn draw_format_bits(size: usize, bits: u16, modules: &mut [bool]) {
    for i in 0..=5 {
        modules[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[7 * size + 8] = ((bits >> 6) & 1) != 0;
    modules[8 * size + 8] = ((bits >> 7) & 1) != 0;
    modules[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        modules[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    for i in 0..8 {
        modules[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        modules[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
    modules[(size - 8) * size + 8] = true;
}

fn compute_penalty(size: usize, modules: &[bool]) -> u32 {
    let mut penalty = 0u32;

    // Rule 1: runs of >= 5 adjacent modules of the same color in rows and columns
    for y in 0..size {
        let mut run_color = modules[y * size];
        let mut run_len = 1u32;
        for x in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }
    for x in 0..size {
        let mut run_color = modules[x];
        let mut run_len = 1u32;
        for y in 1..size {
            let c = modules[y * size + x];
            if c == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    penalty += 3 + (run_len - 5);
                }
                run_color = c;
                run_len = 1;
            }
        }
        if run_len >= 5 {
            penalty += 3 + (run_len - 5);
        }
    }

    // Rule 2: 2x2 blocks of same color
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = modules[y * size + x];
            if c == modules[y * size + x + 1]
                && c == modules[(y + 1) * size + x]
                && c == modules[(y + 1) * size + x + 1]
            {
                penalty += 3;
            }
        }
    }

    // Rule 4: dark/light balance
    let dark = modules.iter().filter(|&&m| m).count();
    let total = modules.len();
    let pct = (dark * 100) / total;
    let diff = pct.abs_diff(50) / 5;
    penalty += (diff as u32) * 10;

    penalty
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_short_and_pqc_pairing_uri_qr_matrices() {
        let short = encode_qr(b"kyrel://pair?v=2&host=dev").unwrap();
        assert_eq!(short.version, 2);
        assert_eq!(short.size, 25);
        // Top-left finder center (3, 3) must be dark; separator (7, 0) must be light.
        assert!(short.get(3, 3));
        assert!(!short.get(7, 0));
        // Dark module at (8, size - 8) must be dark.
        assert!(short.get(8, short.size - 8));

        // Full ML-KEM-768 + X25519 + Ed25519 pairing URI (~1850 bytes) fits comfortably in <= V40.
        let large_payload = vec![b'A'; 1850];
        let large = encode_qr(&large_payload).unwrap();
        assert!(large.version >= 30 && large.version <= 40);
        let rendered = large.render_utf8();
        assert!(rendered.contains('█'));
        assert!(rendered.contains('▀') || rendered.contains('▄'));
    }
}
