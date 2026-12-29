mod expand;
mod inherit;

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail, ensure};
use quick_xml::{Reader, events::Event};
use serde_json::{Value, json};

// A depth bound also bounds recursive drop of the temporary XML tree. All addresses
// are byte addresses; all span ends below are exclusive.
#[derive(Clone)]
struct Node {
    tag: String,
    derived_from: Option<String>,
    text: String,
    children: Vec<Node>,
}

impl Node {
    fn parse(bytes: &[u8]) -> Result<Self> {
        let mut reader = Reader::from_reader(bytes);
        reader.config_mut().expand_empty_elements = true;
        let mut stack = Vec::<Self>::new();
        let mut root = None;
        loop {
            match reader.read_event()? {
                Event::Start(start) => {
                    ensure!(stack.len() < 64, "excessive SVD nesting");
                    let tag = std::str::from_utf8(start.name().as_ref())?.to_owned();
                    // The schema leaves this subtree to vendors. Its own tags, attributes
                    // and names are not register declarations and must not enter the index.
                    if tag == "vendorExtensions" && stack.len() == 1 && stack[0].tag == "device" {
                        reader.read_to_end(start.name())?;
                        continue;
                    }
                    let mut derived_from = None;
                    for attr in start.attributes() {
                        let attr = attr?;
                        let key = std::str::from_utf8(attr.key.as_ref())?;
                        if key == "derivedFrom"
                            && matches!(
                                tag.as_str(),
                                "peripheral"
                                    | "cluster"
                                    | "register"
                                    | "field"
                                    | "enumeratedValues"
                            )
                        {
                            derived_from = Some(
                                quick_xml::escape::unescape(std::str::from_utf8(
                                    attr.value.as_ref(),
                                )?)?
                                .into_owned(),
                            );
                        } else {
                            ensure!(
                                tag == "device"
                                    && (key == "schemaVersion"
                                        || key == "noNamespaceSchemaLocation"
                                        || key == "xmlns"
                                        || key.starts_with("xmlns:")
                                        || key.ends_with(":noNamespaceSchemaLocation")),
                                "unsupported SVD <{tag}> attribute {key}"
                            );
                        }
                    }
                    stack.push(Node {
                        tag,
                        derived_from,
                        text: String::new(),
                        children: Vec::new(),
                    });
                }
                Event::End(_) => {
                    let node = stack.pop().context("unmatched SVD end tag")?;
                    if let Some(parent) = stack.last_mut() {
                        parent.children.push(node);
                    } else {
                        ensure!(root.replace(node).is_none(), "multiple SVD roots");
                    }
                }
                Event::Text(text) => {
                    let s = std::str::from_utf8(text.as_ref())?;
                    if let Some(n) = stack.last_mut() {
                        n.text.push_str(s);
                    } else {
                        ensure!(s.trim().is_empty(), "text outside SVD root");
                    }
                }
                Event::CData(text) => stack
                    .last_mut()
                    .context("CDATA outside SVD root")?
                    .text
                    .push_str(std::str::from_utf8(text.as_ref())?),
                Event::GeneralRef(reference) => {
                    let entity = format!("&{};", std::str::from_utf8(reference.as_ref())?);
                    stack
                        .last_mut()
                        .context("reference outside SVD root")?
                        .text
                        .push_str(&quick_xml::escape::unescape(&entity)?);
                }
                Event::Decl(_) | Event::Comment(_) => (),
                Event::Eof => break,
                _ => bail!("unsupported SVD XML construct"),
            }
        }
        ensure!(stack.is_empty(), "unterminated SVD element");
        root.context("missing SVD root")
    }

    fn accepts(&self, names: &[&str]) -> Result<()> {
        ensure!(
            self.text.trim().is_empty(),
            "unexpected text in <{}>",
            self.tag
        );
        for child in &self.children {
            ensure!(
                names.contains(&child.tag.as_str()),
                "unsupported <{}> in <{}>",
                child.tag,
                self.tag
            );
        }
        Ok(())
    }

    fn one(&self, tag: &str) -> Result<Option<&Node>> {
        let mut it = self.children.iter().filter(|n| n.tag == tag);
        let first = it.next();
        ensure!(it.next().is_none(), "duplicate <{tag}> in <{}>", self.tag);
        Ok(first)
    }

    fn get(&self, tag: &str) -> Result<Option<&str>> {
        self.one(tag)?
            .map(|n| {
                ensure!(
                    n.children.is_empty() && !n.text.trim().is_empty(),
                    "expected text in <{tag}>"
                );
                Ok(n.text.trim())
            })
            .transpose()
    }

    fn required(&self, tag: &str) -> Result<&str> {
        self.get(tag)?
            .with_context(|| format!("missing <{tag}> in <{}>", self.tag))
    }

    fn number(&self, tag: &str) -> Result<Option<u64>> {
        self.get(tag)?
            .map(number)
            .transpose()
            .with_context(|| format!("invalid <{tag}>"))
    }
}

fn number(text: &str) -> Result<u64> {
    let (digits, radix) =
        if let Some(s) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
            (s, 16)
        } else if let Some(s) = text
            .strip_prefix("0b")
            .or_else(|| text.strip_prefix("0B"))
            .or_else(|| text.strip_prefix('#'))
        {
            (s, 2)
        } else {
            (text, 10)
        };
    ensure!(
        !digits.is_empty() && digits.bytes().all(|b| (b as char).is_digit(radix)),
        "invalid unsigned integer {text}"
    );
    Ok(u64::from_str_radix(digits, radix)?)
}

#[derive(Clone, Copy)]
struct Access {
    read: bool,
    write: bool,
}

impl Access {
    fn at(self, node: &Node) -> Result<Self> {
        Ok(match node.get("access")? {
            None => self,
            Some("read-only") => Self {
                read: true,
                write: false,
            },
            Some("write-only" | "writeOnce") => Self {
                read: false,
                write: true,
            },
            Some("read-write" | "read-writeOnce" | "read-writeonce") => Self {
                read: true,
                write: true,
            },
            Some(access) => bail!("unknown SVD access {access}"),
        })
    }
}

struct Field {
    name: String,
    start: u32,
    width: u32,
    access: Access,
    write_labels: BTreeMap<u64, BTreeSet<String>>,
}

fn span(start: u32, width: u32) -> String {
    if width == 1 {
        format!("[{start}]")
    } else {
        format!("[{}:{start}]", start + (width - 1))
    }
}

impl Field {
    fn parse(
        n: &Node,
        bits: u32,
        access: Access,
        warnings: &mut BTreeMap<String, usize>,
    ) -> Result<Self> {
        let name = n.required("name")?.to_owned();
        let bounds = |low: u64, high: u64| -> Result<(u64, u64)> {
            ensure!(high >= low, "invalid bit range for {name}");
            Ok((
                low,
                (high - low)
                    .checked_add(1)
                    .context("field width overflow")?,
            ))
        };
        n.accepts(&[
            "name",
            "description",
            "resetValue",
            "bitOffset",
            "bitWidth",
            "lsb",
            "msb",
            "bitRange",
            "access",
            "enumeratedValues",
            "modifiedWriteValues",
            "readAction",
            "writeConstraint",
        ])?;
        if n.one("resetValue")?.is_some() {
            // A vendor-supplied field reset is not a value observed at this access.
            warn(warnings, "field_reset_value_unused");
        }
        let access = access.at(n)?;
        let (start, width) = match (
            n.number("bitOffset")?,
            n.number("bitWidth")?,
            n.number("lsb")?,
            n.number("msb")?,
            n.get("bitRange")?,
        ) {
            (Some(start), width, None, None, None) => (start, width.unwrap_or(1)),
            (None, None, Some(low), Some(high), None) => bounds(low, high)?,
            (None, None, None, None, Some(range)) => {
                let (high, low) = range
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(|s| s.split_once(':'))
                    .context("expected bitRange [msb:lsb]")?;
                bounds(number(low)?, number(high)?)?
            }
            _ => bail!("incomplete or conflicting field position for {name}"),
        };
        ensure!(
            start < u64::from(bits) && width > 0 && width <= u64::from(bits) - start,
            "field {name} extends outside register"
        );
        let mut write_labels = BTreeMap::<_, BTreeSet<_>>::new();
        for group in n.children.iter().filter(|g| g.tag == "enumeratedValues") {
            group.accepts(&["name", "usage", "headerEnumName", "enumeratedValue"])?;
            let write = match group.get("usage")? {
                None | Some("read-write" | "write") => true,
                Some("read") => false,
                Some(other) => bail!("unknown enumeratedValues usage {other}"),
            };
            for item in group.children.iter().filter(|c| c.tag == "enumeratedValue") {
                item.accepts(&["name", "description", "value", "isDefault"])?;
                let label = item.required("name")?;
                match item.get("isDefault")? {
                    Some("true" | "1") => {
                        ensure!(
                            item.get("value")?.is_none(),
                            "default enum with explicit value"
                        );
                        continue;
                    }
                    None | Some("false" | "0") => (),
                    Some(other) => bail!("invalid enum isDefault {other}"),
                }
                let text = item.required("value")?;
                let pattern = text
                    .strip_prefix('#')
                    .or_else(|| text.strip_prefix("0b"))
                    .or_else(|| text.strip_prefix("0B"));
                if let Some(p) = pattern.filter(|p| p.contains(['x', 'X'])) {
                    if !p.bytes().all(|b| matches!(b, b'0' | b'1' | b'x' | b'X')) {
                        warn(warnings, "enum_invalid_value");
                    } else if p.len() > width as usize {
                        warn(warnings, "enum_out_of_range");
                    }
                    continue; // Only exact, direction-compatible values are evidence for labels.
                }
                let Ok(v) = number(text) else {
                    warn(warnings, "enum_invalid_value");
                    continue;
                };
                if width < 64 && v >= 1u64 << width {
                    // A register mask, a split field, and a bad literal can look alike.
                    // None justifies shifting or truncating the value to make a label.
                    warn(warnings, "enum_out_of_range");
                    continue;
                }
                if write {
                    write_labels.entry(v).or_default().insert(label.to_owned());
                }
            }
        }
        Ok(Self {
            name,
            start: start as u32,
            width: width as u32,
            access,
            write_labels,
        })
    }
}

struct Register {
    name: String,
    bits: u32,
    access: Access,
    fields: Vec<Field>,
}

pub struct Catalog {
    registers: BTreeMap<u64, Vec<Register>>,
    ranges: Vec<(u64, u64)>,
    pub(super) warnings: BTreeMap<String, usize>,
}

pub(super) fn warn(warnings: &mut BTreeMap<String, usize>, code: &str) {
    if let Some(count) = warnings.get_mut(code) {
        *count += 1;
    } else {
        warnings.insert(code.to_owned(), 1);
    }
}

fn size(n: &Node, inherited: Option<u32>) -> Result<Option<u32>> {
    match n.number("size")? {
        None => Ok(inherited),
        Some(v) => {
            ensure!(
                v > 0 && v <= 64,
                "unsupported register size {v}: expected 1..64 bits"
            );
            Ok(Some(v as u32))
        }
    }
}

impl Catalog {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let mut warnings = BTreeMap::new();
        let root = Node::parse(bytes)?;
        ensure!(root.tag == "device", "expected <device> root");
        let root = expand::flatten(inherit::resolve(root, &mut warnings)?)?;
        root.accepts(&[
            "vendor",
            "vendorID",
            "name",
            "series",
            "version",
            "description",
            "licenseText",
            "vendorExtensions",
            "protection",
            "cpu",
            "headerSystemFilename",
            "headerDefinitionsPrefix",
            "addressUnitBits",
            "width",
            "size",
            "access",
            "resetValue",
            "resetMask",
            "peripherals",
        ])?;
        match root.number("addressUnitBits")?.unwrap_or(8) {
            8 => (),
            // Espressif's ESP32 SVDs declare 32 but publish byte addresses:
            // e.g. ESP32 AES.IDLE is base + 4, not base + 16 (ESP-IDF).
            // Preserve offsets, array increments and block extents unchanged.
            32 if root.get("vendorID")? == Some("ESPRESSIF")
                && root
                    .get("name")?
                    .is_some_and(|s| s == "ESP32" || s.starts_with("ESP32-"))
                && root.number("width")? == Some(32) =>
            {
                warn(&mut warnings, "espressif_byte_offsets");
            }
            unit => {
                bail!("unsupported addressUnitBits {unit}: byte addresses cannot be established")
            }
        }
        let default_size = size(&root, None)?;
        let access = Access {
            read: true,
            write: true,
        }
        .at(&root)?;
        let ps = root.one("peripherals")?.context("missing peripherals")?;
        ps.accepts(&["peripheral"])?;
        let mut registers = BTreeMap::<_, Vec<Register>>::new();
        let mut ranges = Vec::new();
        let mut names = BTreeSet::new();
        for p in &ps.children {
            p.accepts(&[
                "name",
                "version",
                "description",
                "alternatePeripheral",
                "prependToName",
                "appendToName",
                "protection",
                "disableCondition",
                "groupName",
                "headerStructName",
                "baseAddress",
                "size",
                "access",
                "resetValue",
                "resetMask",
                "addressBlock",
                "interrupt",
                "registers",
            ])?;
            let port = p.required("name")?;
            ensure!(names.insert(port), "duplicate peripheral {port}");
            let mut base = None;
            for leaf in p.children.iter().filter(|n| n.tag == "baseAddress") {
                ensure!(
                    leaf.children.is_empty(),
                    "expected numeric baseAddress in {port}"
                );
                let value = number(leaf.text.trim())?;
                if let Some(first) = base {
                    ensure!(
                        first == value,
                        "conflicting baseAddress in {port}: {first:#x} and {value:#x}"
                    );
                    warn(&mut warnings, "repeated_identical_base_address");
                } else {
                    base = Some(value);
                }
            }
            let base = base.with_context(|| format!("missing <baseAddress> in {port}"))?;
            let mut end = base;
            for block in p.children.iter().filter(|c| c.tag == "addressBlock") {
                block.accepts(&["offset", "size", "usage", "protection"])?;
                let offset = number(block.required("offset")?)?;
                let length = number(block.required("size")?)?;
                if length == 0 {
                    warn(&mut warnings, "empty_address_block");
                    continue;
                }
                end = end.max(
                    base.checked_add(offset)
                        .and_then(|b| b.checked_add(length))
                        .context("addressBlock overflow")?,
                );
            }
            let default_size = size(p, default_size)?;
            let access = access.at(p)?;
            let blocks = p.children.iter().filter(|n| n.tag == "registers");
            // Keep the existing spelling of unique names. Only duplicated names
            // need their alternate group to distinguish the hardware views.
            let mut raw_names = BTreeMap::new();
            for (index, regs) in blocks.clone().enumerate() {
                if index != 0 {
                    warn(&mut warnings, "repeated_registers_block");
                }
                regs.accepts(&["register"])?;
                for reg in &regs.children {
                    raw_names
                        .entry(reg.required("name")?)
                        .and_modify(|repeated| *repeated = true)
                        .or_insert(false);
                }
            }
            let mut alternate_offsets = BTreeMap::new();
            let mut alternate_views = BTreeSet::new();
            for regs in blocks {
                for reg in &regs.children {
                    reg.accepts(&[
                        "name",
                        "displayName",
                        "description",
                        "alternateGroup",
                        "protection",
                        "alternateRegister",
                        "addressOffset",
                        "size",
                        "access",
                        "resetValue",
                        "resetMask",
                        "dataType",
                        "fields",
                        "modifiedWriteValues",
                        "readAction",
                        "writeConstraint",
                    ])?;
                    let name = reg.required("name")?;
                    let group = reg.get("alternateGroup")?;
                    let bits = size(reg, default_size)?
                        .with_context(|| format!("missing size for {port}.{name}"))?;
                    // Only the occupied byte span rounds up. Native observations
                    // must still match the exact declared bit width.
                    if bits % 8 != 0 {
                        warn(&mut warnings, "non_byte_register_width");
                    }
                    let addr = base
                        .checked_add(number(reg.required("addressOffset")?)?)
                        .context("register address overflow")?;
                    end = end.max(
                        addr.checked_add(u64::from(bits.div_ceil(8)))
                            .context("register span overflow")?,
                    );
                    let alias = if raw_names[name] {
                        ensure!(
                            *alternate_offsets.entry(name).or_insert(addr) == addr,
                            "duplicate register {port}.{name} has conflicting addresses"
                        );
                        ensure!(
                            alternate_views.insert((name, group)),
                            "duplicate register {port}.{name} with the same alternate group"
                        );
                        if let Some(group) = group {
                            let qualified = format!("{name}@{group}");
                            ensure!(
                                !name.contains('@')
                                    && !group.contains('@')
                                    && !raw_names.contains_key(qualified.as_str()),
                                "ambiguous register qualification {port}.{qualified}"
                            );
                            format!("{port}.{qualified}")
                        } else {
                            format!("{port}.{name}")
                        }
                    } else {
                        format!("{port}.{name}")
                    };
                    let access = access.at(reg)?;
                    let mut fields = Vec::new();
                    if let Some(fs) = reg.one("fields")? {
                        fs.accepts(&["field"])?;
                        for f in &fs.children {
                            fields.push(
                                Field::parse(f, bits, access, &mut warnings)
                                    .with_context(|| format!("fields of {port}.{name}"))?,
                            );
                        }
                    }
                    registers.entry(addr).or_default().push(Register {
                        name: alias,
                        bits,
                        access,
                        fields,
                    });
                }
            }
            if end > base {
                ranges.push((base, end));
            }
        }
        for regs in registers.values_mut() {
            regs.sort_unstable_by(|a, b| a.name.cmp(&b.name));
        }
        Ok(Self {
            registers,
            ranges,
            warnings,
        })
    }

    pub(super) fn summary(&self) -> Value {
        let registers: usize = self.registers.values().map(Vec::len).sum();
        let fields: usize = self
            .registers
            .values()
            .flatten()
            .map(|r| r.fields.len())
            .sum();
        let mut summary =
            json!({"addresses": self.registers.len(), "registers": registers, "fields": fields});
        if !self.warnings.is_empty() {
            summary["warnings"] = json!(self.warnings);
        }
        summary
    }

    pub fn is_peripheral_word(&self, address: u64) -> bool {
        self.ranges
            .iter()
            .any(|&(start, end)| start <= address.saturating_add(3) && address < end)
    }

    pub fn interpret(
        &self,
        address: Option<u64>,
        width_bits: u32,
        direction: &str,
        value: Option<u64>,
        slice: Option<(u32, u32)>,
        digest: &str,
    ) -> Value {
        let regs = address
            .and_then(|a| self.registers.get(&a))
            .map_or(&[][..], Vec::as_slice);
        let mut winner = None;
        let status = if address.is_none() {
            "unknown_target"
        } else if regs.is_empty() {
            "unmapped_address"
        } else if width_bits == 0 {
            "unknown_width"
        } else if !matches!(direction, "read" | "write") {
            "unknown_direction"
        } else {
            let mut status = "width_mismatch";
            for r in regs.iter().filter(|r| r.bits == width_bits) {
                if if direction == "write" {
                    r.access.write
                } else {
                    r.access.read
                } {
                    if winner.replace(r).is_some() {
                        winner = None;
                        status = "ambiguous";
                        break;
                    }
                    status = "resolved";
                } else if winner.is_none() {
                    status = "access_mismatch";
                }
            }
            status
        };
        let mut fields = Vec::new();
        if let Some(r) = winner {
            if direction == "write" {
                if let Some(v) = value {
                    for f in r.fields.iter().filter(|f| f.access.write) {
                        let n = (v >> f.start) & (u64::MAX >> (64 - f.width));
                        let mut label = format!("{}{}={n}", f.name, span(f.start, f.width));
                        if let Some(labels) = f.write_labels.get(&n).filter(|s| s.len() == 1) {
                            label.push_str(&format!(" ({})", labels.first().unwrap()));
                        }
                        fields.push(label);
                    }
                }
            } else if let Some((start, width)) =
                slice.filter(|&(s, w)| s < r.bits && w > 0 && w <= r.bits - s)
            {
                let mut exact = r
                    .fields
                    .iter()
                    .filter(|f| f.access.read && (f.start, f.width) == (start, width));
                let first = exact.next();
                let name = first
                    .filter(|_| exact.next().is_none())
                    .map_or("", |f| f.name.as_str());
                fields.push(format!("{name}{}", span(start, width)));
            }
        }
        json!({"sha256":digest, "status":status, "alias":winner.map(|r| &r.name), "candidates":regs.iter().map(|r| &r.name).collect::<Vec<_>>(), "fields":fields})
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(regs: &str) -> String {
        format!(
            "<device><size>16</size><peripherals><peripheral><name>P</name><baseAddress>0x10</baseAddress><registers>{regs}</registers></peripheral></peripherals></device>"
        )
    }

    #[test]
    fn alternate_views_across_blocks_keep_their_fields_and_permissions() {
        let xml = device(
            r#"<register><name>R</name><alternateGroup>IN</alternateGroup><addressOffset>0</addressOffset>
            <access>read-only</access><fields><field><name>READY</name><bitOffset>0</bitOffset></field></fields></register>
            </registers><registers>
            <register><name>R</name><alternateGroup>OUT</alternateGroup><addressOffset>0</addressOffset>
            <access>write-only</access><fields><field><name>START</name><bitOffset>0</bitOffset></field></fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        let read = cat.interpret(Some(16), 16, "read", None, Some((0, 1)), "");
        assert_eq!(read["alias"], "P.R@IN");
        assert_eq!(read["fields"], json!(["READY[0]"]));
        let write = cat.interpret(Some(16), 16, "write", Some(1), None, "");
        assert_eq!(write["alias"], "P.R@OUT");
        assert_eq!(write["fields"], json!(["START[0]=1"]));
        let both = xml.replace("write-only", "read-write");
        let cat = Catalog::parse(both.as_bytes()).unwrap();
        let read = cat.interpret(Some(16), 16, "read", None, Some((0, 1)), "");
        assert_eq!(read["status"], "ambiguous");
        assert_eq!(read["candidates"], json!(["P.R@IN", "P.R@OUT"]));
        assert_eq!(read["fields"], json!([]));
        assert!(Catalog::parse(xml.replace(">OUT<", ">IN<").as_bytes()).is_err());
    }

    #[test]
    fn repeated_bases_must_describe_the_same_address() {
        let xml = device("<register><name>R</name><addressOffset>2</addressOffset></register>");
        let repeated = xml.replace(
            "</baseAddress>",
            "</baseAddress><baseAddress>16</baseAddress>",
        );
        let cat = Catalog::parse(repeated.as_bytes()).unwrap();
        assert_eq!(
            cat.interpret(Some(18), 16, "read", None, None, "")["alias"],
            "P.R"
        );
        let conflicting = repeated.replace("<baseAddress>16<", "<baseAddress>32<");
        assert!(Catalog::parse(conflicting.as_bytes()).is_err());
    }

    #[test]
    fn register_width_is_not_the_rounded_byte_span() {
        for (bits, bytes) in [(1, 1), (7, 1), (9, 2), (33, 5), (63, 8)] {
            let xml = device(&format!(
                "<register><name>R</name><addressOffset>0</addressOffset><size>{bits}</size></register>"
            ));
            let cat = Catalog::parse(xml.as_bytes()).unwrap();
            assert!(cat.is_peripheral_word(16 + bytes - 1));
            assert!(!cat.is_peripheral_word(16 + bytes));
            for observed in [8, 16, 32, 64] {
                let row = cat.interpret(Some(16), observed, "read", None, None, "");
                assert_eq!(row["status"], "width_mismatch");
                assert_eq!(row["candidates"], json!(["P.R"]));
            }
        }
    }

    #[test]
    fn esp32_byte_offsets_are_not_a_general_word_address_heuristic() {
        let regs = "<register><dim>2</dim><dimIncrement>4</dimIncrement><name>R%s</name><addressOffset>4</addressOffset></register>";
        for (vendor, unit, accepted) in [
            ("ESPRESSIF", 32, true),
            ("OTHER", 32, false),
            ("ESPRESSIF", 16, false),
            ("OTHER", 8, true),
        ] {
            let xml = device(regs)
                .replace("<device>", &format!("<device><vendorID>{vendor}</vendorID><name>ESP32-C3</name><width>32</width><addressUnitBits>{unit}</addressUnitBits>"))
                .replace("<registers>", "<addressBlock><offset>0</offset><size>16</size><usage>registers</usage></addressBlock><registers>");
            let parsed = Catalog::parse(xml.as_bytes());
            if !accepted {
                assert!(parsed.is_err());
                continue;
            }
            let cat = parsed.unwrap();
            for (addr, alias) in [(20, "P.R0"), (24, "P.R1")] {
                assert_eq!(
                    cat.interpret(Some(addr), 16, "read", None, None, "")["alias"],
                    alias
                );
            }
            assert!(cat.is_peripheral_word(31));
            assert!(!cat.is_peripheral_word(32));
        }
    }

    #[test]
    fn permissions_and_enum_usage_are_independent() {
        let xml = device(
            r#"<register><name>R</name><addressOffset>4</addressOffset><access>read-only</access></register>
          <register><name>W</name><addressOffset>4</addressOffset><access>write-only</access><fields><field><name>CMD</name><bitRange>[5:4]</bitRange>
          <enumeratedValues><usage>read</usage><enumeratedValue><name>READY</name><value>3</value></enumeratedValue></enumeratedValues>
          <enumeratedValues><usage>write</usage><enumeratedValue><name>GO</name><value>#11</value></enumeratedValue><enumeratedValue><name>GROUP</name><value>#1x</value></enumeratedValue></enumeratedValues>
          </field></fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        let row = cat.interpret(Some(20), 16, "write", Some(0x30), None, "test");
        assert_eq!(
            row,
            json!({"sha256":"test","status":"resolved","alias":"P.W","candidates":["P.R","P.W"],"fields":["CMD[5:4]=3 (GO)"]})
        );
        assert_eq!(
            cat.interpret(Some(20), 16, "read", None, Some((4, 2)), "")["fields"],
            json!(["[5:4]"])
        );
        assert!(cat.is_peripheral_word(13));
        assert!(!cat.is_peripheral_word(12));
        assert!(!cat.is_peripheral_word(22));
    }

    #[test]
    fn unusable_enum_values_do_not_relabel_field_values() {
        let xml = device(
            r#"<register><name>R</name><addressOffset>0</addressOffset><access>read-writeonce</access>
            <fields><field><name>MODE</name><bitRange>[5:4]</bitRange><enumeratedValues>
            <enumeratedValue><name>RUN</name><value>1</value></enumeratedValue>
            <enumeratedValue><name>MASK</name><value>0x20</value></enumeratedValue>
            <enumeratedValue><name>BAD</name><value>0b12</value></enumeratedValue>
            </enumeratedValues></field></fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        for (value, expected) in [
            (0, "MODE[5:4]=0"),
            (1, "MODE[5:4]=1 (RUN)"),
            (2, "MODE[5:4]=2"),
        ] {
            assert_eq!(
                cat.interpret(Some(16), 16, "write", Some(value << 4), None, "")["fields"],
                json!([expected])
            );
        }
        assert_eq!(
            cat.interpret(Some(16), 16, "read", None, Some((4, 2)), "")["fields"],
            json!(["MODE[5:4]"])
        );
        assert!(cat.warnings.contains_key("enum_out_of_range"));
        assert!(cat.warnings.contains_key("enum_invalid_value"));
        let malformed = xml.replace("<value>0b12</value>", "<value>1</value><value>2</value>");
        assert!(Catalog::parse(malformed.as_bytes()).is_err());
    }

    #[test]
    fn qualified_forward_reference_and_local_overrides() {
        let xml = device(
            r#"<register><name>STATUS</name><addressOffset>0</addressOffset><access>read-only</access><fields>
          <field derivedFrom="P.COMMAND.MODE"><name>STATE</name></field>
          <field derivedFrom="STATE"><name>ALSO_STATE</name></field>
          <field derivedFrom="STATE"><name>UPPER</name><bitOffset>8</bitOffset></field>
          </fields></register><register><name>COMMAND</name><addressOffset>0</addressOffset><access>write-only</access><fields>
          <field><name>MODE</name><bitRange>[5:4]</bitRange><enumeratedValues><usage>write</usage><enumeratedValue><name>GO</name><value>3</value></enumeratedValue></enumeratedValues></field>
          <field derivedFrom="MODE"><name>COPY</name><bitOffset>0</bitOffset></field>
          <field derivedFrom="COPY"><name>ACTION</name><msb>10</msb><lsb>8</lsb><enumeratedValues><enumeratedValue><name>CLEAR</name><value>#011</value></enumeratedValue></enumeratedValues></field>
          </fields></register>"#,
        );
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        assert_eq!(
            cat.interpret(Some(16), 16, "write", Some(0x323), None, "")["fields"],
            json!(["MODE[5:4]=2", "COPY[1:0]=3 (GO)", "ACTION[10:8]=3 (CLEAR)"])
        );
        for (start, width, expected) in [(4, 2, "[5:4]"), (8, 2, "UPPER[9:8]"), (8, 1, "[8]")] {
            assert_eq!(
                cat.interpret(Some(16), 16, "read", None, Some((start, width)), "")["fields"],
                json!([expected])
            );
        }
        let cycle = xml.replace("P.COMMAND.MODE", "ALSO_STATE");
        assert!(Catalog::parse(cycle.as_bytes()).is_err());
    }

    #[test]
    fn vendor_extension_names_do_not_join_the_inheritance_index() {
        let xml = device("<register><name>R</name><addressOffset>0</addressOffset></register>")
            .replace("<device>", "<device noNamespaceSchemaLocation='CMSIS-SVD.xsd'>")
            .replace("</device>", "<vendorExtensions><book type='datasheet'/><register derivedFrom='missing'/></vendorExtensions></device>");
        let cat = Catalog::parse(xml.as_bytes()).unwrap();
        assert_eq!(
            cat.summary(),
            json!({"addresses":1,"registers":1,"fields":0})
        );
    }

    #[test]
    fn rejects_incomplete_layout_instead_of_guessing() {
        for fragment in [
            "<field derivedFrom='MODE'><name>COPY</name></field>",
            "<field><name>X</name><lsb>0</lsb><msb>16</msb></field>",
        ] {
            let xml = device(&format!(
                "<register><name>R</name><addressOffset>0</addressOffset><fields>{fragment}</fields></register>"
            ));
            assert!(Catalog::parse(xml.as_bytes()).is_err());
        }
        let xml = device(
            "<register><name>R</name><addressOffset>0xffffffffffffffff</addressOffset></register>",
        );
        assert!(Catalog::parse(xml.as_bytes()).is_err());
    }
}
