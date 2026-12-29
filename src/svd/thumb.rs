//! A straight-line Thumb evidence reader, not an emulator. Only exact encodings
//! below advance the cursor; in particular IT, calls and branches terminate it.
use super::{Transfer, catalog::Catalog};
use anyhow::{Context, Result, ensure};
use object::elf;
use object::read::elf::{ElfFile32, FileHeader, ProgramHeader, SectionHeader, Sym};
use object::{LittleEndian as Le, Object, ObjectSection};

type Image<'a> = ElfFile32<'a, Le>;

// Require the same file bytes from both views of the ELF. A partial overlap
// counts as a competing mapping, even if it cannot contain the whole word.
fn mapped(image: &Image<'_>, address: u64, size: u64, code: bool) -> Option<usize> {
    let overlaps = |start: u32, length: u32| {
        let start = u64::from(start);
        start.max(address) < (start + u64::from(length)).min(address + size)
    };
    let mut sections = image.elf_section_table().enumerate().filter(|(_, s)| {
        s.sh_flags(Le).contains(elf::SHF_ALLOC) && overlaps(s.sh_addr(Le), s.sh_size(Le))
    });
    let (_, sec) = sections.next()?;
    let flags = sec.sh_flags(Le);
    if sections.next().is_some()
        || sec.sh_type(Le) != elf::SHT_PROGBITS
        || flags.intersects(elf::SHF_WRITE | elf::SHF_TLS | elf::SHF_COMPRESSED)
        || (code && !flags.contains(elf::SHF_EXECINSTR))
    {
        return None;
    }
    let mut loads = image
        .elf_program_headers()
        .iter()
        .filter(|p| p.p_type(Le) == elf::PT_LOAD && overlaps(p.p_vaddr(Le), p.p_memsz(Le)));
    let ph = loads.next()?;
    let pf = ph.p_flags(Le);
    if loads.next().is_some()
        || !pf.contains(elf::PF_R)
        || pf.contains(elf::PF_W)
        || (code && !pf.contains(elf::PF_X))
    {
        return None;
    }
    let so = address.checked_sub(u64::from(sec.sh_addr(Le)))?;
    let po = address.checked_sub(u64::from(ph.p_vaddr(Le)))?;
    let offset = so + u64::from(sec.sh_offset(Le));
    (so + size <= u64::from(sec.sh_size(Le))
        && po + size <= u64::from(ph.p_filesz(Le).min(ph.p_memsz(Le)))
        && offset == po + u64::from(ph.p_offset(Le))
        && offset + size <= image.data().len() as u64)
        .then(|| offset as usize)
}

#[derive(Clone, Copy)]
enum Reg {
    Unknown,
    Constant(u32),
    Rom(usize),
    Read(usize),
}

fn extraction(first: u16, second: u16) -> Option<(usize, usize, u32, u32)> {
    if first & 0xfff0 != 0xf3c0 || second & 0x8020 != 0 {
        return None;
    }
    let src = usize::from(first & 15);
    let dst = usize::from((second >> 8) & 15);
    let lo = u32::from(((second >> 12) & 7) * 4 + ((second >> 6) & 3));
    let width = u32::from(second & 31) + 1;
    (src < 13 && dst < 13 && lo + width <= 32).then_some((dst, src, lo, width))
}

pub(super) fn observe(
    bytes: &[u8],
    entry: u64,
    catalog: &Catalog,
) -> Result<(String, Vec<Transfer>)> {
    let image = Image::parse(bytes)?;
    let header = image.elf_header();
    ensure!(
        header.e_machine(Le) == elf::EM_ARM
            && header.e_type(Le) == elf::ET_EXEC
            && image.is_little_endian(),
        "expected a linked little-endian ARM ELF32"
    );
    let sections = image.elf_section_table();
    let mut attrs = sections
        .enumerate()
        .filter(|(_, s)| s.sh_type(Le) == elf::SHT_ARM_ATTRIBUTES);
    let attr = attrs.next().context("missing ARM attributes")?.0;
    ensure!(
        attrs.next().is_none()
            && crate::image::svd_v7m_attributes(image.section_by_index(attr)?.data()?),
        "expected ARMv7-M Thumb-2 attributes"
    );
    ensure!(
        entry <= u64::from(u32::MAX) && entry & 1 == 0,
        "expected an aligned Thumb entry"
    );
    let table = image.elf_symbol_table();
    let mut funcs = table
        .enumerate()
        .filter(|(_, s)| s.st_type() == elf::STT_FUNC && u64::from(s.st_value(Le)) & !1 == entry);
    let (row, func) = funcs.next().context("no declared function at entry")?;
    ensure!(
        funcs.next().is_none() && func.st_value(Le) & 1 == 1 && func.st_size(Le) >= 2,
        "expected one sized Thumb function"
    );
    let index = table
        .symbol_section(Le, func, row)?
        .context("function has no section")?;
    let sec = image.section_by_index(index)?;
    let raw = sections.section(index)?;
    ensure!(
        raw.sh_type(Le) == elf::SHT_PROGBITS
            && raw
                .sh_flags(Le)
                .contains(elf::SHF_ALLOC | elf::SHF_EXECINSTR),
        "function is not in an allocated code section"
    );
    let mut end = entry + u64::from(func.st_size(Le));
    ensure!(
        sec.address() <= entry && end <= sec.address() + sec.size() && end <= 1 << 32,
        "invalid function extent"
    );
    let strings = image.section_by_index(table.string_section())?.data()?;
    let symbol_name = |offset: u32| -> Result<&[u8]> {
        let bytes = strings
            .get(offset as usize..)
            .context("invalid symbol name")?;
        Ok(&bytes[..bytes
            .iter()
            .position(|&b| b == 0)
            .context("unterminated symbol name")?])
    };
    let name = std::str::from_utf8(symbol_name(func.st_name(Le))?)?.to_owned();
    let mut prior = None;
    for (row, s) in table.enumerate() {
        if table.symbol_section(Le, s, row)? != Some(index) {
            continue;
        }
        let address = u64::from(s.st_value(Le));
        if address >= end {
            continue;
        }
        if s.st_type() == elf::STT_FUNC && address & !1 > entry {
            end = end.min(address & !1);
        }
        if s.st_type() != elf::STT_NOTYPE || s.st_bind() != elf::STB_LOCAL {
            continue;
        }
        let n = symbol_name(s.st_name(Le))?;
        let mode = n.split(|&b| b == b'.').next().unwrap_or_default();
        if !matches!(mode, b"$a" | b"$d" | b"$t") {
            continue;
        }
        ensure!(
            address >= sec.address() && s.st_size(Le) == 0 && (mode == b"$d" || address & 1 == 0),
            "invalid ARM mapping symbol"
        );
        if address > entry {
            end = address;
        } else if prior.is_none_or(|(a, _)| a < address) {
            prior = Some((address, mode == b"$t"));
        } else if let Some((a, thumb)) = &mut prior
            && *a == address
        {
            *thumb &= mode == b"$t";
        }
    }
    ensure!(
        prior.is_some_and(|(_, thumb)| thumb),
        "no Thumb mapping at function entry"
    );
    let len = end - entry;
    let offset = mapped(&image, entry, len, true).context("ambiguous or invalid code mapping")?;
    let code = &bytes[offset..offset + len as usize];
    let mut regs = [Reg::Unknown; 13];
    let mut rows: Vec<Transfer> = Vec::new();
    let mut at = 0;
    while let Some(h) = code.get(at..at + 2) {
        let site = entry + at as u64;
        let h = u16::from_le_bytes([h[0], h[1]]);
        at += 2;
        if h >> 11 == 4 {
            // MOVS Rd,#imm8 (T1)
            regs[usize::from(h >> 8 & 7)] = Reg::Constant(u32::from(h & 255));
            continue;
        }
        if h == 0xbf00 {
            continue;
        } // NOP, not the rest of the IT/hint space.
        if h >> 11 >= 0b11101 {
            let Some(b) = code.get(at..at + 2) else { break };
            let Some((dst, src, lo, width)) = extraction(h, u16::from_le_bytes([b[0], b[1]]))
            else {
                break;
            };
            if let Reg::Read(i) = regs[src]
                && lo + width <= rows[i].width_bits
                && rows[i].slice.is_none()
            {
                rows[i].slice = Some((lo, width));
                rows[i].method.push_str(&format!(
                    "; {site:#x}: ubfx r{dst}, r{src}, #{lo}, #{width}"
                ));
            }
            regs[dst] = Reg::Unknown;
            at += 2;
            continue;
        }
        // LDR literal (T1), or the six immediate low-register transfers (T1).
        let (load, bits, rt, base, imm, rn) = if h >> 11 == 9 {
            (
                true,
                32,
                usize::from(h >> 8 & 7),
                Some((site as u32).wrapping_add(4) & !3),
                u32::from(h & 255) * 4,
                None,
            )
        } else if (12..=17).contains(&(h >> 11)) {
            let bits = match h >> 12 {
                6 => 32,
                7 => 8,
                _ => 16,
            };
            let rn = usize::from(h >> 3 & 7);
            let addr = match regs[rn] {
                Reg::Constant(v) => Some(v),
                Reg::Rom(off) => {
                    let v = u32::from_le_bytes(bytes[off..off + 4].try_into()?);
                    regs[rn] = Reg::Constant(v);
                    Some(v)
                }
                _ => None,
            };
            (
                h & 0x800 != 0,
                bits,
                usize::from(h & 7),
                addr,
                u32::from(h >> 6 & 31) * (bits / 8),
                Some(rn),
            )
        } else {
            break;
        };
        let address = base.map(|a| u64::from(a.wrapping_add(imm)));
        if load
            && bits == 32
            && let Some(a) = address
            && a <= 0x1fff_fffc
            && a % 4 == 0
            && !catalog.is_peripheral_word(a)
            && let Some(off) = mapped(&image, a, 4, false)
        {
            regs[rt] = Reg::Rom(off);
            continue;
        }
        let value = match (load, regs[rt]) {
            (false, Reg::Constant(v)) => Some(u64::from(v) & ((1u64 << bits) - 1)),
            _ => None,
        };
        let op = if load { "ldr" } else { "str" };
        let suffix = match bits {
            8 => "b",
            16 => "h",
            _ => "",
        };
        let base = rn.map_or_else(|| "pc".to_owned(), |r| format!("r{r}"));
        if load {
            regs[rt] = Reg::Read(rows.len());
        }
        rows.push(Transfer {
            site,
            address,
            width_bits: bits,
            direction: if load { "read" } else { "write" },
            method: format!("Zword Thumb: {op}{suffix} r{rt}, [{base}, #{imm}]"),
            value,
            slice: None,
        });
        if !load && address.is_none() {
            break;
        }
    }
    Ok((name, rows))
}

#[cfg(test)]
mod tests {
    use super::extraction;
    #[test]
    fn ubfx_does_not_accept_other_bitfield_operations_or_reserved_encodings() {
        assert_eq!(extraction(0xf3c0, 0x1001), Some((0, 0, 4, 2)));
        for (h, b) in [
            (0xf340, 0x1001),
            (0xf3c0, 0x1021),
            (0xf3c0, 0x9001),
            (0xf3c0, 0x70c1),
            (0xf3cf, 0x1001),
        ] {
            assert_eq!(extraction(h, b), None);
        }
    }
}
