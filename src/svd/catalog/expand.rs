use super::{Node, number};
use anyhow::{Context, Result, bail, ensure};

const MAX_DECLARATIONS: u64 = 250_000;
const MAX_NODES: u64 = 2_000_000;
const MAX_BYTES: u64 = 128 << 20;
const DIM: &[&str] = &[
    "dim",
    "dimIncrement",
    "dimIndex",
    "dimName",
    "dimArrayIndex",
];

// Account for the Cartesian product before cloning even the first template. Count
// metadata too: a small number of registers can carry a large enum or description.
fn charge(left: &mut u64, count: u64, cost: u64) -> Result<()> {
    *left = count
        .checked_mul(cost)
        .and_then(|n| left.checked_sub(n))
        .context("SVD expansion limit exceeded")?;
    Ok(())
}

fn budget(n: &Node, depth: usize, copies: u64, left: &mut [u64; 3]) -> Result<()> {
    ensure!(depth < 64, "excessive SVD expansion nesting");
    let copies = if matches!(
        n.tag.as_str(),
        "peripheral" | "cluster" | "register" | "field"
    ) {
        let count = n.number("dim")?.unwrap_or(1);
        ensure!(count > 0, "zero SVD dimension");
        let copies = copies
            .checked_mul(count)
            .context("SVD dimension overflow")?;
        charge(&mut left[0], copies, 1)?;
        copies
    } else {
        copies
    };
    charge(&mut left[1], copies, 1)?;
    charge(&mut left[2], copies, (n.tag.len() + n.text.len()) as u64)?;
    for child in &n.children {
        budget(child, depth + 1, copies, left)?;
    }
    Ok(())
}

enum Labels {
    Numbers(u64),
    Letters(u8),
    List(Vec<String>),
}

impl Labels {
    fn parse(index: Option<&str>, count: u64) -> Result<Self> {
        let Some(index) = index else {
            return Ok(Self::Numbers(0));
        };
        if !index.contains(',')
            && let Some((a, b)) = index.split_once('-')
        {
            let (a, b) = (a.trim(), b.trim());
            if let (Ok(low), Ok(high)) = (a.parse::<u64>(), b.parse::<u64>()) {
                ensure!(
                    high.checked_sub(low) == Some(count - 1),
                    "dimIndex range does not match dim"
                );
                return Ok(Self::Numbers(low));
            }
            if let ([low], [high]) = (a.as_bytes(), b.as_bytes())
                && ((low.is_ascii_uppercase() && high.is_ascii_uppercase())
                    || (low.is_ascii_lowercase() && high.is_ascii_lowercase()))
            {
                ensure!(
                    high.checked_sub(*low).map(u64::from) == Some(count - 1),
                    "dimIndex range does not match dim"
                );
                return Ok(Self::Letters(*low));
            }
            bail!("invalid dimIndex range {index}");
        }
        ensure!(
            index.split(',').count() as u64 == count,
            "dimIndex list does not match dim"
        );
        let mut labels = Vec::new();
        for label in index.split(',').map(str::trim) {
            ensure!(
                !label.is_empty()
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "invalid dimIndex label {label}"
            );
            labels.push(label.to_owned());
        }
        Ok(Self::List(labels))
    }

    fn at(&self, index: u64) -> String {
        match self {
            Self::Numbers(first) => (first + index).to_string(), // bounded by validated range
            Self::Letters(first) => char::from(first + index as u8).to_string(),
            Self::List(labels) => labels[index as usize].clone(),
        }
    }
}

pub(super) fn member_index(dim: u64, dim_index: Option<&str>, label: &str) -> Result<Option<u64>> {
    ensure!(
        (1..=MAX_DECLARATIONS).contains(&dim),
        "invalid SVD dimension {dim}"
    );
    Ok(match Labels::parse(dim_index, dim)? {
        Labels::Numbers(first) => label
            .parse::<u64>()
            .ok()
            .filter(|value| label == value.to_string())
            .and_then(|value| value.checked_sub(first))
            .filter(|index| *index < dim),
        Labels::Letters(first) => match label.as_bytes() {
            [letter] => letter
                .checked_sub(first)
                .map(u64::from)
                .filter(|index| *index < dim),
            _ => None,
        },
        Labels::List(labels) => {
            let mut matching = labels
                .iter()
                .enumerate()
                .filter(|(_, s)| s.as_str() == label);
            let first = matching.next().map(|(i, _)| i as u64);
            ensure!(
                matching.next().is_none(),
                "ambiguous dimIndex label {label}"
            );
            first
        }
    })
}

fn leaf(n: &mut Node, tag: &str, value: String) {
    if let Some(child) = n.children.iter_mut().find(|c| c.tag == tag) {
        child.text = value;
    } else {
        n.children.push(Node {
            tag: tag.into(),
            derived_from: None,
            text: value,
            children: Vec::new(),
        });
    }
}

fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).context("SVD offset overflow")
}

fn shift(n: &mut Node, delta: u64) -> Result<()> {
    if delta == 0 {
        return Ok(());
    }
    if n.tag == "field" {
        if let Some(range) = n.get("bitRange")? {
            let (high, low) = range
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .and_then(|s| s.split_once(':'))
                .context("expected bitRange [msb:lsb]")?;
            let value = format!(
                "[{}:{}]",
                add(number(high)?, delta)?,
                add(number(low)?, delta)?
            );
            leaf(n, "bitRange", value);
        } else if n.one("lsb")?.is_some() {
            for tag in ["lsb", "msb"] {
                let value = add(number(n.required(tag)?)?, delta)?;
                leaf(n, tag, value.to_string());
            }
        } else {
            let value = add(number(n.required("bitOffset")?)?, delta)?;
            leaf(n, "bitOffset", value.to_string());
        }
    } else {
        let tag = if n.tag == "peripheral" {
            "baseAddress"
        } else {
            "addressOffset"
        };
        let value = add(number(n.required(tag)?)?, delta)?;
        leaf(n, tag, value.to_string());
    }
    Ok(())
}

fn instances(mut n: Node, mut emit: impl FnMut(Node) -> Result<()>) -> Result<()> {
    let Some(count) = n.number("dim")? else {
        ensure!(
            !n.children.iter().any(|c| DIM.contains(&c.tag.as_str())),
            "array metadata without dim"
        );
        return emit(n);
    };
    let stride = number(n.required("dimIncrement")?)?;
    let labels = Labels::parse(n.get("dimIndex")?, count)?;
    let name = n.required("name")?.to_owned();
    ensure!(
        name.matches("%s").count() == 1,
        "array name {name} must contain one %s"
    );
    // dimName and dimArrayIndex describe generated C types/enumerators, not
    // instance names or field values. Only dimIndex supplies substitution labels.
    n.children.retain(|c| !DIM.contains(&c.tag.as_str()));
    let mut expand = |mut item: Node, i: u64| {
        leaf(&mut item, "name", name.replace("%s", &labels.at(i)));
        shift(
            &mut item,
            i.checked_mul(stride).context("SVD array stride overflow")?,
        )?;
        emit(item)
    };
    for i in 0..count - 1 {
        expand(n.clone(), i)?;
    }
    expand(n, count - 1)
}

#[derive(Clone, Copy, Default)]
struct Scope<'a> {
    path: &'a str,
    offset: u64,
    size: Option<&'a str>,
    access: Option<&'a str>,
}

fn registers(n: Node, scope: Scope<'_>, out: &mut Vec<Node>, names: &mut u64) -> Result<()> {
    ensure!(
        matches!(n.tag.as_str(), "cluster" | "register"),
        "unsupported <{}> in registers",
        n.tag
    );
    instances(n, |mut item| {
        let name = item.required("name")?;
        charge(names, 1, (scope.path.len() + name.len() + 1) as u64)?;
        let path = if scope.path.is_empty() {
            name.to_owned()
        } else {
            format!("{}.{name}", scope.path)
        };
        if item.tag == "cluster" {
            item.accepts(&[
                "name",
                "description",
                "alternateCluster",
                "headerStructName",
                "addressOffset",
                "size",
                "access",
                "resetValue",
                "resetMask",
                "protection",
                "register",
                "cluster",
            ])?;
            let offset = add(scope.offset, number(item.required("addressOffset")?)?)?;
            let size = super::size(&item, None)?.map(|bits| bits.to_string());
            super::Access {
                read: true,
                write: true,
            }
            .at(&item)?;
            let access = item.get("access")?.map(str::to_owned);
            let nested = Scope {
                path: &path,
                offset,
                size: size.as_deref().or(scope.size),
                access: access.as_deref().or(scope.access),
            };
            for child in item
                .children
                .into_iter()
                .filter(|n| matches!(n.tag.as_str(), "cluster" | "register"))
            {
                registers(child, nested, out, names)?;
            }
        } else {
            leaf(&mut item, "name", path);
            shift(&mut item, scope.offset)?;
            for (tag, value) in [("size", scope.size), ("access", scope.access)] {
                if let Some(value) = value
                    && item.one(tag)?.is_none()
                {
                    leaf(&mut item, tag, value.to_owned());
                }
            }
            for fs in item.children.iter_mut().filter(|n| n.tag == "fields") {
                fs.accepts(&["field"])?;
                for field in std::mem::take(&mut fs.children) {
                    instances(field, |f| {
                        fs.children.push(f);
                        Ok(())
                    })?;
                }
            }
            out.push(item);
        }
        Ok(())
    })
}

pub(super) fn flatten(mut root: Node) -> Result<Node> {
    budget(&root, 0, 1, &mut [MAX_DECLARATIONS, MAX_NODES, MAX_BYTES])?;
    let mut names = MAX_BYTES;
    for ps in root.children.iter_mut().filter(|n| n.tag == "peripherals") {
        ps.accepts(&["peripheral"])?;
        for peripheral in std::mem::take(&mut ps.children) {
            instances(peripheral, |mut p| {
                for regs in p.children.iter_mut().filter(|n| n.tag == "registers") {
                    regs.accepts(&["register", "cluster"])?;
                    for entry in std::mem::take(&mut regs.children) {
                        registers(entry, Scope::default(), &mut regs.children, &mut names)?;
                    }
                }
                ps.children.push(p);
                Ok(())
            })?;
        }
    }
    Ok(root)
}

#[cfg(test)]
mod tests {
    use super::super::Catalog;
    use super::*;

    #[test]
    fn nested_arrays_keep_qualified_names_offsets_aliases_and_properties() {
        let xml = br#"<device><peripherals><peripheral>
          <dim>2</dim><dimIncrement>4096</dimIncrement><dimIndex>A-B</dimIndex>
          <name>GPIO%s</name><baseAddress>0x40000000</baseAddress><size>32</size>
          <registers><cluster><name>PORT[%s]</name><addressOffset>0x100</addressOffset>
            <dim>2</dim><dimIncrement>64</dimIncrement><dimIndex>1-2</dimIndex>
            <access>read-only</access><size>16</size>
            <cluster><name>CONFIG</name><addressOffset>8</addressOffset><access>write-only</access>
              <register><name>MODE_%s</name><addressOffset>2</addressOffset>
                <dim>2</dim><dimIncrement>2</dimIncrement><dimIndex>LOW,HIGH</dimIndex>
                <dimName>ModeType</dimName><dimArrayIndex><headerEnumName>Indices</headerEnumName></dimArrayIndex>
                <fields><field><name>PIN%s</name><dim>2</dim><dimIncrement>3</dimIncrement>
                  <bitRange>[2:1]</bitRange><enumeratedValues><enumeratedValue><name>OUTPUT</name>
                    <value>2</value></enumeratedValue></enumeratedValues></field></fields>
              </register>
              <register><name>MODE_ALIAS</name><addressOffset>4</addressOffset><access>read-only</access></register>
            </cluster>
          </cluster></registers>
        </peripheral></peripherals></device>"#;
        let catalog = Catalog::parse(xml).unwrap();
        let aliases = &catalog.registers[&0x4000_114c];
        let mode = aliases
            .iter()
            .find(|r| r.name == "GPIOB.PORT[2].CONFIG.MODE_HIGH")
            .unwrap();
        assert_eq!(mode.bits, 16);
        assert!(mode.access.write && !mode.access.read);
        let pin = mode.fields.iter().find(|f| f.name == "PIN1").unwrap();
        assert_eq!((pin.start, pin.width), (4, 2));
        assert!(pin.write_labels[&2].contains("OUTPUT"));
        let alias = aliases
            .iter()
            .find(|r| r.name == "GPIOB.PORT[2].CONFIG.MODE_ALIAS")
            .unwrap();
        assert!(alias.access.read && !alias.access.write);
    }

    #[test]
    fn nested_dimensions_share_one_expansion_budget() {
        let xml =
            br#"<device><peripherals><peripheral><name>GPIO%s</name><baseAddress>0</baseAddress>
          <dim>1000</dim><dimIncrement>4096</dimIncrement><registers><register><name>PIN%s</name>
          <dim>1000</dim><dimIncrement>4</dimIncrement><addressOffset>0</addressOffset>
          </register></registers></peripheral></peripherals></device>"#;
        assert!(flatten(Node::parse(xml).unwrap()).is_err());
    }

    #[test]
    fn shifts_bit_offset_and_lsb_msb_in_bits() {
        for position in [
            "<bitOffset>4</bitOffset><bitWidth>2</bitWidth>",
            "<lsb>4</lsb><msb>5</msb>",
        ] {
            let xml = format!(
                "<field><name>ADC%s</name><dim>2</dim><dimIncrement>3</dimIncrement>{position}</field>"
            );
            let mut offsets = Vec::new();
            instances(Node::parse(xml.as_bytes()).unwrap(), |f| {
                offsets.push((
                    f.required("name")?.to_owned(),
                    f.number("bitOffset")?.or(f.number("lsb")?),
                    f.number("msb")?,
                ));
                Ok(())
            })
            .unwrap();
            assert_eq!(
                offsets[1],
                (
                    "ADC1".to_owned(),
                    Some(7),
                    position.contains("msb").then_some(8)
                )
            );
        }
    }

    #[test]
    fn invalid_dimensions_and_overflow_are_rejected() {
        for (dim, index, stride, base) in [
            ("0", "0", "1", "0"),
            ("2", "A-C", "1", "0"),
            ("2", "3-1", "1", "0"),
            ("2", "a,", "1", "0"),
            ("250001", "0-250000", "1", "0"),
            ("3", "0-2", "18446744073709551615", "0"),
            ("2", "0-1", "1", "18446744073709551615"),
        ] {
            let xml = format!(
                "<device><peripherals><peripheral><name>UART%s</name><baseAddress>{base}</baseAddress><dim>{dim}</dim><dimIndex>{index}</dimIndex><dimIncrement>{stride}</dimIncrement></peripheral></peripherals></device>"
            );
            assert!(
                flatten(Node::parse(xml.as_bytes()).unwrap()).is_err(),
                "{xml}"
            );
        }
    }
}
