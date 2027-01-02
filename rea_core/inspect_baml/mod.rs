#![allow(dead_code)]
//! `inspect_baml`: REA's own reader for WPF BAML 0.96 resource dictionaries.
//!
//! The record grammar follows WPF's own `BamlRecordManager` (dotnet/wpf): a
//! header naming the reader, updater and writer versions, then a stream of
//! records that this module walks without loading any type. WPF's system
//! types, properties and strings are named from the generated known-type
//! table in `known.rs`; every other name comes from the document's own
//! tables.
//!
//! White-room translation of upstream rea-agents 7.1.0
//! `src/domain/managed/bamlDecoder.ts`: the same record grammar, REA's own
//! Rust implementation.

use crate::plist;
use crate::Json;
use std::collections::HashMap;

/// WPF's known type, property and string tables, generated from dotnet/wpf.
pub mod known;

/// The tools this module answers for.
pub const TOOLS: &[&str] = &["inspect_baml"];

/// Read one BAML resource dictionary and describe its element tree.
pub fn call(tool: &str, args: &Json) -> Result<Json, String> {
    match tool {
        "inspect_baml" => inspect_baml(args),
        other => Err(format!("unknown tool {other}")),
    }
}

/// Decode the BAML document named by the `path` argument.
fn inspect_baml(args: &Json) -> Result<Json, String> {
    let _deadline = plist::begin_deadline(args)?;
    let path = plist::require_path(args)?;
    let limits = BamlLimits::from_args(args)?;
    let bytes = plist::read_bytes(path, limits.max_file_bytes)?;
    let header = parse_baml_header(&bytes)?;
    let known = known_ids()?;
    let declared = Declared::default();
    let mut state = WalkState::new(&declared, &limits, known);
    let (records, offset) = walk_records(&bytes, &header, &mut state)?;
    assemble_baml_document(path, &bytes, &header, records, offset, &mut state)
}

/// One string argument, when it is present and is a string.
fn arg_string(args: &Json, key: &str) -> Option<String> {
    match args {
        Json::Obj(fields) => match fields.get(key) {
            Some(Json::Str(value)) => Some(value.clone()),
            _ => None,
        },
        _ => None,
    }
}

#[cfg(not(test))]
crate::register_lane!(TOOLS, call);

#[cfg(test)]
mod mounted_surface {
    use super::known;
    use super::{call, Json, TOOLS};

    /// The module answers for exactly the one tool the catalog advertises.
    #[test]
    fn inspect_baml_names_its_tool() {
        assert_eq!(TOOLS, &["inspect_baml"]);
    }

    /// A call with no path is refused before any byte is read.
    #[test]
    fn inspect_baml_refuses_a_missing_path() {
        let error = call("inspect_baml", &crate::obj(Vec::new()))
            .expect_err("a missing path is refused");
        assert!(error.contains("path"), "the refusal names the missing argument: {error}");
    }

    /// A path that is not a string is refused the way a missing one is.
    #[test]
    fn inspect_baml_refuses_a_path_that_is_not_a_string() {
        let error = call("inspect_baml", &crate::obj(vec![("path", Json::Num("7".to_string()))]))
            .expect_err("a non-string path is refused");
        assert!(error.contains("path"), "the refusal names the argument: {error}");
    }

    /// A name this module does not answer for is refused, never aliased.
    #[test]
    fn inspect_baml_refuses_an_unknown_tool() {
        let error = call("inspect_baml_unknown", &crate::obj(Vec::new()))
            .expect_err("an unknown tool is refused");
        assert!(error.contains("unknown tool"), "the refusal names the unknown tool: {error}");
    }

    /// The known-type table carries WPF's own system type names and assemblies.
    #[test]
    fn known_types_name_wpf_system_types() {
        assert!(known::WPF_BAML_KNOWN_TYPES.len() > 100);
        assert!(known::WPF_BAML_KNOWN_TYPES
            .iter()
            .any(|(name, _)| *name == "System.Windows.ResourceDictionary"));
    }
}

// ---------------------------------------------------------------------------
// Header and record cursor
// ---------------------------------------------------------------------------

/// The reader version this module accepts; every other version is refused.
const BAML_READER_VERSION: &str = "0.96";

/// The 4-byte length, UTF-16 "MSBAML" and three version pairs.
const BAML_HEADER_BYTES: usize = 28;

/// The 12-byte UTF-16LE feature name every BAML stream starts with.
const BAML_SIGNATURE: [u8; 12] = *b"M\0S\0B\0A\0M\0L\0";

/// The part of the BAML header this reader needs.
struct BamlHeader {
    reader_version: String,
    updater_version: String,
    writer_version: String,
    records_start: usize,
}

/// Parse the BAML header: the feature size, the feature name and the three
/// version pairs (reader, updater, writer) in order.
fn parse_baml_header(bytes: &[u8]) -> Result<BamlHeader, String> {
    if bytes.len() < 4 {
        return Err("The BAML header is truncated".to_string());
    }
    let feature_bytes = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let feature_end = 4usize
        .checked_add(feature_bytes)
        .and_then(|value| value.checked_add((4 - feature_bytes % 4) % 4))
        .ok_or_else(|| "The file does not start with an MSBAML header".to_string())?;
    if feature_bytes != 12 || bytes.len() < feature_end + 12 {
        return Err("The file does not start with an MSBAML header".to_string());
    }
    if bytes[4..16] != BAML_SIGNATURE {
        return Err("The header feature is not MSBAML".to_string());
    }
    let version_at = |at: usize| -> String {
        let first = u16::from_le_bytes([bytes[at], bytes[at + 1]]);
        let second = u16::from_le_bytes([bytes[at + 2], bytes[at + 3]]);
        format!("{first}.{second}")
    };
    let reader_version = version_at(feature_end);
    let updater_version = version_at(feature_end + 4);
    let writer_version = version_at(feature_end + 8);
    if reader_version != BAML_READER_VERSION {
        return Err(format!(
            "BAML reader version {reader_version} is not {BAML_READER_VERSION}"
        ));
    }
    Ok(BamlHeader {
        reader_version,
        updater_version,
        writer_version,
        records_start: feature_end + 12,
    })
}

/// Read one 7-bit-continued integer at `offset` inside the record ending at
/// `end`, returning the value and how many bytes it occupied.
fn read_int7(bytes: &[u8], offset: usize, end: usize) -> Result<(u32, usize), String> {
    let mut value: u32 = 0;
    let mut shift: u32 = 0;
    let mut at = offset;
    loop {
        if at >= end {
            return Err("The 7-bit integer is truncated".to_string());
        }
        let byte = bytes[at];
        at += 1;
        value |= ((byte & 0x7f) as u32) << shift;
        if byte & 0x80 == 0 {
            return Ok((value, at - offset));
        }
        shift += 7;
        if shift >= 35 {
            return Err("The 7-bit integer is not valid".to_string());
        }
    }
}

/// A cursor over one record's bytes; every read is bounded by `end`.
struct RecordCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
    end: usize,
    field: &'a str,
}

impl<'a> RecordCursor<'a> {
    fn new(bytes: &'a [u8], offset: usize, end: usize, field: &'a str) -> Self {
        RecordCursor { bytes, offset, end, field }
    }

    fn need(&self, size: usize) -> Result<(), String> {
        if self.offset.saturating_add(size) > self.end {
            return Err(format!("{} overruns its record", self.field));
        }
        Ok(())
    }

    fn u8(&mut self) -> Result<u8, String> {
        self.need(1)?;
        let value = self.bytes[self.offset];
        self.offset += 1;
        Ok(value)
    }

    fn u16(&mut self) -> Result<u16, String> {
        self.need(2)?;
        let value = u16::from_le_bytes([self.bytes[self.offset], self.bytes[self.offset + 1]]);
        self.offset += 2;
        Ok(value)
    }

    fn i16(&mut self) -> Result<i16, String> {
        self.need(2)?;
        let value = i16::from_le_bytes([self.bytes[self.offset], self.bytes[self.offset + 1]]);
        self.offset += 2;
        Ok(value)
    }

    fn u32(&mut self) -> Result<u32, String> {
        self.need(4)?;
        let value = u32::from_le_bytes([
            self.bytes[self.offset],
            self.bytes[self.offset + 1],
            self.bytes[self.offset + 2],
            self.bytes[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(value)
    }

    fn i32(&mut self) -> Result<i32, String> {
        self.need(4)?;
        let value = i32::from_le_bytes([
            self.bytes[self.offset],
            self.bytes[self.offset + 1],
            self.bytes[self.offset + 2],
            self.bytes[self.offset + 3],
        ]);
        self.offset += 4;
        Ok(value)
    }

    /// `BinaryReader.ReadString`: a 7-bit byte length, then that many UTF-8
    /// bytes. A leading byte-order mark is kept as its own code point, and
    /// invalid UTF-8 is refused rather than replaced.
    fn string(&mut self) -> Result<String, String> {
        let (length, size) = read_int7(self.bytes, self.offset, self.end).map_err(|_| {
            format!(
                "{} string length is not a valid 7-bit integer",
                self.field
            )
        })?;
        self.offset += size;
        let length = length as usize;
        self.need(length)?;
        let text = std::str::from_utf8(&self.bytes[self.offset..self.offset + length])
            .map_err(|_| format!("{} is not valid UTF-8", self.field))?
            .to_string();
        self.offset += length;
        Ok(text)
    }

    fn remaining(&self) -> usize {
        self.end - self.offset
    }
}

// ---------------------------------------------------------------------------
// Record grammar (dotnet/wpf BamlRecords.cs)
// ---------------------------------------------------------------------------

/// How one BAML record carries its size.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecordLayout {
    /// The slot at index 0 names no record.
    Unknown,
    /// A fixed number of bytes after the type byte.
    Fixed(usize),
    /// A 7-bit size that counts its own bytes.
    Variable,
}

/// `BamlRecordType` in its own order; the index is the record's type byte.
/// Fixed widths count bytes after the type byte.
const RECORD_LAYOUTS: &[(&str, RecordLayout)] = &[
    ("Unknown", RecordLayout::Unknown),
    ("DocumentStart", RecordLayout::Fixed(6)),
    ("DocumentEnd", RecordLayout::Fixed(0)),
    ("ElementStart", RecordLayout::Fixed(3)),
    ("ElementEnd", RecordLayout::Fixed(0)),
    ("Property", RecordLayout::Variable),
    ("PropertyCustom", RecordLayout::Variable),
    ("PropertyComplexStart", RecordLayout::Fixed(2)),
    ("PropertyComplexEnd", RecordLayout::Fixed(0)),
    ("PropertyArrayStart", RecordLayout::Fixed(2)),
    ("PropertyArrayEnd", RecordLayout::Fixed(0)),
    ("PropertyIListStart", RecordLayout::Fixed(2)),
    ("PropertyIListEnd", RecordLayout::Fixed(0)),
    ("PropertyIDictionaryStart", RecordLayout::Fixed(2)),
    ("PropertyIDictionaryEnd", RecordLayout::Fixed(0)),
    ("LiteralContent", RecordLayout::Variable),
    ("Text", RecordLayout::Variable),
    ("TextWithConverter", RecordLayout::Variable),
    ("RoutedEvent", RecordLayout::Variable),
    ("ClrEvent", RecordLayout::Variable),
    ("XmlnsProperty", RecordLayout::Variable),
    ("XmlAttribute", RecordLayout::Variable),
    ("ProcessingInstruction", RecordLayout::Variable),
    ("Comment", RecordLayout::Variable),
    ("DefTag", RecordLayout::Variable),
    ("DefAttribute", RecordLayout::Variable),
    ("EndAttributes", RecordLayout::Fixed(0)),
    ("PIMapping", RecordLayout::Variable),
    ("AssemblyInfo", RecordLayout::Variable),
    ("TypeInfo", RecordLayout::Variable),
    ("TypeSerializerInfo", RecordLayout::Variable),
    ("AttributeInfo", RecordLayout::Variable),
    ("StringInfo", RecordLayout::Variable),
    ("PropertyStringReference", RecordLayout::Fixed(4)),
    ("PropertyTypeReference", RecordLayout::Fixed(4)),
    ("PropertyWithExtension", RecordLayout::Fixed(6)),
    ("PropertyWithConverter", RecordLayout::Variable),
    ("DeferableContentStart", RecordLayout::Fixed(4)),
    ("DefAttributeKeyString", RecordLayout::Variable),
    ("DefAttributeKeyType", RecordLayout::Fixed(9)),
    ("KeyElementStart", RecordLayout::Fixed(9)),
    ("KeyElementEnd", RecordLayout::Fixed(0)),
    ("ConstructorParametersStart", RecordLayout::Fixed(0)),
    ("ConstructorParametersEnd", RecordLayout::Fixed(0)),
    ("ConstructorParameterType", RecordLayout::Fixed(2)),
    ("ConnectionId", RecordLayout::Fixed(4)),
    ("ContentProperty", RecordLayout::Fixed(2)),
    ("NamedElementStart", RecordLayout::Fixed(3)),
    ("StaticResourceStart", RecordLayout::Fixed(3)),
    ("StaticResourceEnd", RecordLayout::Fixed(0)),
    ("StaticResourceId", RecordLayout::Fixed(2)),
    ("TextWithId", RecordLayout::Variable),
    ("PresentationOptionsAttribute", RecordLayout::Variable),
    ("LineNumberAndPosition", RecordLayout::Fixed(8)),
    ("LinePosition", RecordLayout::Fixed(4)),
    ("OptimizedStaticResource", RecordLayout::Fixed(3)),
    ("PropertyWithStaticResourceId", RecordLayout::Fixed(4)),
];

/// The record type bytes this walk reads by name.
mod r {
    pub const DOCUMENT_START: u8 = 1;
    pub const DOCUMENT_END: u8 = 2;
    pub const ELEMENT_START: u8 = 3;
    pub const ELEMENT_END: u8 = 4;
    pub const PROPERTY: u8 = 5;
    pub const PROPERTY_CUSTOM: u8 = 6;
    pub const PROPERTY_COMPLEX_START: u8 = 7;
    pub const PROPERTY_COMPLEX_END: u8 = 8;
    pub const PROPERTY_ARRAY_START: u8 = 9;
    pub const PROPERTY_ARRAY_END: u8 = 10;
    pub const PROPERTY_ILIST_START: u8 = 11;
    pub const PROPERTY_ILIST_END: u8 = 12;
    pub const PROPERTY_IDICTIONARY_START: u8 = 13;
    pub const PROPERTY_IDICTIONARY_END: u8 = 14;
    pub const LITERAL_CONTENT: u8 = 15;
    pub const TEXT: u8 = 16;
    pub const TEXT_WITH_CONVERTER: u8 = 17;
    pub const ROUTED_EVENT: u8 = 18;
    pub const CLR_EVENT: u8 = 19;
    pub const XMLNS_PROPERTY: u8 = 20;
    pub const XML_ATTRIBUTE: u8 = 21;
    pub const DEF_TAG: u8 = 24;
    pub const DEF_ATTRIBUTE: u8 = 25;
    pub const END_ATTRIBUTES: u8 = 26;
    pub const PIMAPPING: u8 = 27;
    pub const ASSEMBLY_INFO: u8 = 28;
    pub const TYPE_INFO: u8 = 29;
    pub const TYPE_SERIALIZER_INFO: u8 = 30;
    pub const ATTRIBUTE_INFO: u8 = 31;
    pub const STRING_INFO: u8 = 32;
    pub const PROPERTY_STRING_REFERENCE: u8 = 33;
    pub const PROPERTY_TYPE_REFERENCE: u8 = 34;
    pub const PROPERTY_WITH_EXTENSION: u8 = 35;
    pub const PROPERTY_WITH_CONVERTER: u8 = 36;
    pub const DEFERABLE_CONTENT_START: u8 = 37;
    pub const DEF_ATTRIBUTE_KEY_STRING: u8 = 38;
    pub const DEF_ATTRIBUTE_KEY_TYPE: u8 = 39;
    pub const KEY_ELEMENT_START: u8 = 40;
    pub const KEY_ELEMENT_END: u8 = 41;
    pub const CONSTRUCTOR_PARAMETERS_START: u8 = 42;
    pub const CONSTRUCTOR_PARAMETERS_END: u8 = 43;
    pub const CONSTRUCTOR_PARAMETER_TYPE: u8 = 44;
    pub const CONTENT_PROPERTY: u8 = 46;
    pub const NAMED_ELEMENT_START: u8 = 47;
    pub const STATIC_RESOURCE_START: u8 = 48;
    pub const STATIC_RESOURCE_END: u8 = 49;
    pub const STATIC_RESOURCE_ID: u8 = 50;
    pub const TEXT_WITH_ID: u8 = 51;
    pub const PRESENTATION_OPTIONS_ATTRIBUTE: u8 = 52;
    pub const OPTIMIZED_STATIC_RESOURCE: u8 = 55;
    pub const PROPERTY_WITH_STATIC_RESOURCE_ID: u8 = 56;
}

/// `BamlAttributeUsage.RuntimeName`: the attribute that names an element.
const RUNTIME_NAME_USAGE: u32 = 3;
/// `PropertyWithExtension` flags.
const EXTENSION_ID_MASK: u16 = 0x0fff;
const STATIC_EXTENSION_VALUE: u16 = 0x2000;
const TYPE_EXTENSION_VALUE: u16 = 0x4000;
/// `OptimizedStaticResource` flags.
const OPTIMIZED_TYPE_VALUE: u8 = 0x01;
const OPTIMIZED_STATIC_VALUE: u8 = 0x02;
/// `PropertyCustom` serializer identifiers may carry this value-is-a-type flag.
const SERIALIZER_TYPE_VALUE: i32 = 0x4000;

/// The last dotted segment of a full name.
fn short_name(full_name: &str) -> &str {
    match full_name.rfind('.') {
        Some(at) => &full_name[at + 1..],
        None => full_name,
    }
}

/// The markup label an extension type carries: its short name without the
/// `Extension` suffix, with the `Static` and `Type` extensions spelled as
/// their markup prefixes.
fn extension_label(extension: &str) -> String {
    let base = short_name(extension);
    let trimmed = base.strip_suffix("Extension").unwrap_or(base);
    match trimmed {
        "Static" => "x:Static".to_string(),
        "Type" => "x:Type".to_string(),
        other => other.to_string(),
    }
}

/// The positive identifiers of the WPF types this walk names specially.
struct KnownIds {
    binding: i16,
    dynamic_resource: i16,
    static_resource: i16,
    template_binding: i16,
    static_extension: i16,
    type_extension: i16,
    dependency_property_converter: i16,
    boolean_converter: i16,
    enum_converter: i16,
    string_converter: i16,
    brush_serializer: i16,
}

/// The generated known-type table owns the order; each identifier is the
/// entry's index plus one.
fn known_ids() -> Result<KnownIds, String> {
    let id = |full_name: &str| -> Result<i16, String> {
        known::WPF_BAML_KNOWN_TYPES
            .iter()
            .position(|(name, _)| *name == full_name)
            .map(|index| (index + 1) as i16)
            .ok_or_else(|| format!("WPF known type {full_name} is missing"))
    };
    Ok(KnownIds {
        binding: id("System.Windows.Data.Binding")?,
        dynamic_resource: id("System.Windows.DynamicResourceExtension")?,
        static_resource: id("System.Windows.StaticResourceExtension")?,
        template_binding: id("System.Windows.TemplateBindingExtension")?,
        static_extension: id("System.Windows.Markup.StaticExtension")?,
        type_extension: id("System.Windows.Markup.TypeExtension")?,
        dependency_property_converter: id("System.Windows.Markup.DependencyPropertyConverter")?,
        boolean_converter: id("System.ComponentModel.BooleanConverter")?,
        enum_converter: id("System.ComponentModel.EnumConverter")?,
        string_converter: id("System.ComponentModel.StringConverter")?,
        brush_serializer: id("System.Windows.Markup.XamlBrushSerializer")?,
    })
}

/// Binding containers whose child bindings share the container's target
/// property.
const BINDING_CONTAINERS: &[&str] = &[
    "System.Windows.Data.MultiBinding",
    "System.Windows.Data.PriorityBinding",
];

/// The declared names of one BAML document: assemblies, types, attributes,
/// strings, namespaces and CLR mappings, all by their on-disk identifiers.
///
/// The walk declares these records and resolves against them in the same
/// pass, so every map carries interior mutability: `Naming` reads a table
/// while the walk that holds it declares into it.
#[derive(Default)]
struct Declared {
    assemblies: std::cell::RefCell<std::collections::HashMap<i16, String>>,
    types: std::cell::RefCell<std::collections::HashMap<i16, DeclaredType>>,
    attributes: std::cell::RefCell<std::collections::HashMap<i16, DeclaredAttribute>>,
    strings: std::cell::RefCell<std::collections::HashMap<i16, String>>,
    xml_namespaces: std::cell::RefCell<Vec<XmlNamespace>>,
    clr_mappings: std::cell::RefCell<Vec<ClrMapping>>,
}

/// One `TypeInfo` record's name and assembly.
struct DeclaredType {
    name: String,
    assembly_id: i16,
}

/// One `AttributeInfo` record's owner, name and usage.
struct DeclaredAttribute {
    owner_type_id: i16,
    name: String,
    usage: u32,
}

/// One `XmlnsProperty` record; its assemblies resolve to names as it is read.
struct XmlNamespace {
    prefix: String,
    uri: String,
    assemblies: Vec<String>,
}

/// One `PIMapping` record; its assembly resolves to a name as it is read.
struct ClrMapping {
    xml_namespace: String,
    clr_namespace: String,
    assembly: Option<String>,
}

/// One element of the decoded tree.
struct BamlElement {
    index: usize,
    parent: Option<usize>,
    depth: usize,
    type_name: String,
    property: Option<String>,
    role: &'static str,
    name: Option<String>,
    key: Option<String>,
    uid: Option<String>,
    connection_id: Option<i32>,
    properties: Vec<BamlProperty>,
    content: Vec<String>,
}

/// One property value on an element.
struct BamlProperty {
    property: String,
    value_kind: &'static str,
    value: Option<String>,
    converter: Option<String>,
}

/// One binding whose target property is known.
struct Binding {
    element_index: usize,
    property: Option<String>,
    kind: &'static str,
    path: Option<String>,
}

/// One resource dictionary entry's reference from a property.
struct ResourceRef {
    element_index: usize,
    property: String,
    kind: &'static str,
    key: String,
}

/// Which record opened the current scope.
enum Frame {
    /// An element scope; `statics` carries the deferred key's static values.
    Element {
        index: usize,
        statics: Option<Vec<String>>,
    },
    /// A complex property scope, named by the `PropertyComplexStart` record.
    Property { name: String },
    /// A constructor argument scope.
    Constructor,
}

/// One deferred dictionary key with the value position it describes.
struct KeyEntry {
    key: Option<String>,
    value_position: i32,
    statics: Vec<String>,
    attached: bool,
}

/// One deferred resource-dictionary content section: its keys and the map a
/// keyed lookup resolves values through once the key section ends.
struct DeferredSection {
    end: usize,
    keys: Vec<KeyEntry>,
    key_depth: i32,
    values: Option<std::collections::HashMap<i32, KeyEntry>>,
}

/// The per-call budgets this walk honours, with upstream's bounds and defaults.
struct BamlLimits {
    max_file_bytes: usize,
    max_records: usize,
    max_elements: usize,
    max_text_bytes: usize,
}

impl BamlLimits {
    const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
    const MAX_RECORDS: usize = 4_194_304;
    const MAX_ELEMENTS: usize = 262_144;
    const MAX_TEXT_BYTES: usize = 256 * 1024 * 1024;

    /// Read the four limits from the call arguments, or take upstream's
    /// defaults when an argument is absent.
    fn from_args(args: &Json) -> Result<Self, String> {
        Ok(BamlLimits {
            max_file_bytes: limit_arg(
                args,
                "max_file_bytes",
                16 * 1024 * 1024,
                BAML_HEADER_BYTES,
                Self::MAX_FILE_BYTES,
            )?,
            max_records: limit_arg(args, "max_records", 262_144, 1, Self::MAX_RECORDS)?,
            max_elements: limit_arg(args, "max_elements", 16_384, 1, Self::MAX_ELEMENTS)?,
            max_text_bytes: limit_arg(
                args,
                "max_text_bytes",
                64 * 1024 * 1024,
                1,
                Self::MAX_TEXT_BYTES,
            )?,
        })
    }
}

/// One budget argument: present must be an integer inside `min..=max`; absent
/// takes `default`.
fn limit_arg(
    args: &Json,
    key: &str,
    default: usize,
    min: usize,
    max: usize,
) -> Result<usize, String> {
    let value = plist::opt_i64(args, key, default as i64, min as i64, max as i64)?;
    Ok(value as usize)
}

// ---------------------------------------------------------------------------
// Names (up_bamlDecoder.ts typeName, propertyName, stringValue, ...)
// ---------------------------------------------------------------------------

/// The names a decode reports. A negative identifier indexes the WPF known
/// tables; a positive one indexes the document's own declared records; an
/// identifier neither names becomes a `#kind<id>` placeholder and is recorded
/// as unresolved. Every reported name is charged before it is kept.
struct Naming<'a> {
    declared: &'a Declared,
    unresolved: std::collections::BTreeSet<String>,
    text_bytes: usize,
}

impl<'a> Naming<'a> {
    fn new(declared: &'a Declared) -> Self {
        Naming { declared, unresolved: std::collections::BTreeSet::new(), text_bytes: 0 }
    }

    /// Add the UTF-8 byte length of every reported name to the running total
    /// and refuse past the call's `max_text_bytes`.
    fn charge(&mut self, values: &[Option<&str>], max_text_bytes: usize) -> Result<(), String> {
        for value in values.iter().flatten() {
            self.text_bytes = self.text_bytes.saturating_add(value.len());
        }
        if self.text_bytes > max_text_bytes {
            return Err(format!(
                "The report needs more than max_text_bytes={max_text_bytes} bytes of text"
            ));
        }
        Ok(())
    }

    /// Record an identifier neither table names and mint its placeholder.
    fn missing(&mut self, kind: &str, id: i16) -> String {
        self.unresolved.insert(format!("{kind} {id}"));
        format!("#{kind}{id}")
    }

    /// The full name of a type identifier.
    fn type_name(&mut self, id: i16) -> String {
        if id < 0 {
            let index = (-(id as i32) - 1) as usize;
            if let Some((name, _)) = known::WPF_BAML_KNOWN_TYPES.get(index) {
                return (*name).to_string();
            }
        } else if let Some(declared) = self.declared.types.borrow().get(&id) {
            return declared.name.clone();
        }
        self.missing("type", id)
    }

    /// The `Owner.Property` name of an attribute identifier.
    fn property_name(&mut self, id: i16) -> String {
        if id < 0 {
            let index = (-(id as i32) - 1) as usize;
            if let Some(Some((owner, name))) = known::WPF_BAML_KNOWN_PROPERTIES.get(index) {
                let owner_name = known::WPF_BAML_KNOWN_TYPES.get(*owner as usize - 1);
                if let Some((owner_name, _)) = owner_name {
                    return format!("{}.{}", short_name(owner_name), name);
                }
            }
        } else {
            let declared = self
                .declared
                .attributes
                .borrow()
                .get(&id)
                .map(|attribute| (attribute.owner_type_id, attribute.name.clone()));
            if let Some((owner, name)) = declared {
                let owner_name = self.type_name(owner);
                return format!("{}.{}", short_name(&owner_name), name);
            }
        }
        self.missing("property", id)
    }

    /// The value of a string identifier.
    fn string_value(&mut self, id: i16) -> String {
        if id < 0 {
            let key = -(id as i32);
            if let Some((_, value)) = known::WPF_BAML_KNOWN_STRINGS.iter().find(|(k, _)| *k == key)
            {
                return (*value).to_string();
            }
        } else if let Some(value) = self.declared.strings.borrow().get(&id) {
            return value.clone();
        }
        self.missing("string", id)
    }

    /// The assembly a positive identifier names, or `None` when undeclared.
    fn assembly_name(&self, id: i16) -> Option<String> {
        self.declared.assemblies.borrow().get(&id).cloned()
    }

    /// A static member: a negative identifier is a WPF system resource key,
    /// which this reader does not name.
    fn static_member(&mut self, id: i16) -> String {
        if id < 0 {
            format!("SystemResourceKey#{}", -(id as i32))
        } else {
            self.property_name(id)
        }
    }
}

// ---------------------------------------------------------------------------
// Walk state and the frame helpers (up_bamlDecoder.ts lines 287-575)
// ---------------------------------------------------------------------------

/// Every mutable structure one decode carries: the naming tables, the tree
/// being built, the open frames, the binding targets and the deferred
/// resource-dictionary sections.
struct WalkState<'a> {
    naming: Naming<'a>,
    known: KnownIds,
    limits: &'a BamlLimits,
    elements: Vec<BamlElement>,
    bindings: Vec<Binding>,
    references: Vec<ResourceRef>,
    frames: Vec<Frame>,
    element_frames: Vec<usize>,
    binding_targets: Vec<Option<String>>,
    deferred: Vec<DeferredSection>,
    record_counts: std::collections::BTreeMap<&'static str, usize>,
    class_name: Option<String>,
    undecoded_custom_values: usize,
    unbalanced: usize,
}

impl<'a> WalkState<'a> {
    fn new(declared: &'a Declared, limits: &'a BamlLimits, known: KnownIds) -> Self {
        WalkState {
            naming: Naming::new(declared),
            known,
            limits,
            elements: Vec::new(),
            bindings: Vec::new(),
            references: Vec::new(),
            frames: Vec::new(),
            element_frames: Vec::new(),
            binding_targets: Vec::new(),
            deferred: Vec::new(),
            record_counts: std::collections::BTreeMap::new(),
            class_name: None,
            undecoded_custom_values: 0,
            unbalanced: 0,
        }
    }

    /// Charge every reported name against the call's text budget.
    fn charge(&mut self, values: &[Option<&str>]) -> Result<(), String> {
        let max = self.limits.max_text_bytes;
        self.naming.charge(values, max)
    }

    /// The nearest open element: its index and the static values that travel
    /// with its frame.
    fn current_element(&self) -> Option<(usize, Option<&Vec<String>>)> {
        let at = *self.element_frames.last()?;
        match self.frames.get(at) {
            Some(Frame::Element { index, statics }) => Some((*index, statics.as_ref())),
            _ => None,
        }
    }

    /// The property a complex-property frame names, if one is open.
    fn current_property(&self) -> Option<String> {
        match self.frames.last() {
            Some(Frame::Property { name }) => Some(name.clone()),
            _ => None,
        }
    }

    /// The last key of the open key section, if the last deferred section is
    /// still collecting keys.
    fn key_section_last(&mut self) -> Option<&mut KeyEntry> {
        let section = self.deferred.last_mut()?;
        if section.values.is_some() {
            return None;
        }
        section.keys.last_mut()
    }

    /// The deferred key entry that names the value starting at
    /// `record_start`, marked attached by this lookup.
    fn take_deferred_value(
        &mut self,
        record_start: usize,
    ) -> Option<(Option<String>, Vec<String>)> {
        let section = self.deferred.last_mut()?;
        let entry = section.values.as_mut()?.get_mut(&(record_start as i32))?;
        entry.attached = true;
        Some((entry.key.clone(), entry.statics.clone()))
    }

    /// Record one property value on the open element.
    fn add_property(
        &mut self,
        property: String,
        value_kind: &'static str,
        value: Option<String>,
        converter: Option<String>,
    ) -> Result<(), String> {
        let Some(index) = self.element_frames.last().map(|at| match self.frames.get(*at) {
            Some(Frame::Element { index, .. }) => Some(*index),
            _ => None,
        }) else {
            self.unbalanced += 1;
            return Ok(());
        };
        let Some(index) = index else {
            self.unbalanced += 1;
            return Ok(());
        };
        self.charge(&[
            Some(property.as_str()),
            value.as_deref(),
            converter.as_deref(),
        ])?;
        self.elements[index].properties.push(BamlProperty {
            property,
            value_kind,
            value,
            converter,
        });
        Ok(())
    }

    /// Append one text value to the open element's content.
    fn add_content(&mut self, text: String) -> Result<(), String> {
        let Some(index) = self.element_frames.last().map(|at| match self.frames.get(*at) {
            Some(Frame::Element { index, .. }) => Some(*index),
            _ => None,
        }) else {
            self.unbalanced += 1;
            return Ok(());
        };
        let Some(index) = index else {
            self.unbalanced += 1;
            return Ok(());
        };
        self.charge(&[Some(text.as_str())])?;
        self.elements[index].content.push(text);
        Ok(())
    }

    /// DefAttribute (25) and PresentationOptionsAttribute (52): a directive that
    /// either names the open element or annotates its presentation options.
    fn directive_attribute(
        &mut self,
        def: bool,
        value: String,
        directive: String,
    ) -> Result<(), String> {
        if def {
            if let Some((index, _)) = self.current_element() {
                self.charge(&[Some(value.as_str()), Some(directive.as_str())])?;
                match directive.as_str() {
                    "Name" => self.elements[index].name = Some(value.clone()),
                    "Key" => self.elements[index].key = Some(value.clone()),
                    "Uid" => self.elements[index].uid = Some(value.clone()),
                    "Class" => self.class_name = Some(value.clone()),
                    _ => {}
                }
            }
        }
        let prefix = if def { "x" } else { "PresentationOptions" };
        self.add_property(
            format!("{prefix}:{directive}"),
            "directive",
            Some(value),
            None,
        )
    }

    /// Record a static or dynamic resource reference from a property.
    fn reference(
        &mut self,
        property: &str,
        kind: &'static str,
        key: &str,
    ) -> Result<(), String> {
        let Some((index, _)) = self.current_element() else {
            return Ok(());
        };
        self.charge(&[Some(property), Some(key)])?;
        self.references.push(ResourceRef {
            element_index: index,
            property: property.to_string(),
            kind,
            key: key.to_string(),
        });
        Ok(())
    }

    /// Push one element on the open frame stack, naming its type, its property
    /// and its deferred key.
    fn open_element(
        &mut self,
        type_id: i16,
        role: &'static str,
        record_start: usize,
    ) -> Result<usize, String> {
        if self.elements.len() >= self.limits.max_elements {
            return Err(format!(
                "The document has more than max_elements={} elements",
                self.limits.max_elements
            ));
        }
        let parent = self.current_element().map(|(index, statics)| {
            (index, self.elements[index].depth, statics.cloned())
        });
        let parent_index = parent.as_ref().map(|(index, _, _)| *index);
        let depth = match &parent {
            Some((_, parent_depth, _)) => parent_depth + 1,
            None => 0,
        };
        let value = self.take_deferred_value(record_start);
        let type_name = self.naming.type_name(type_id);
        let property = self.current_property();
        let key = value.as_ref().and_then(|(key, _)| key.clone());
        let target = match parent_index {
            Some(parent_index)
                if BINDING_CONTAINERS
                    .contains(&self.elements[parent_index].type_name.as_str()) =>
            {
                self.binding_targets
                    .get(parent_index)
                    .cloned()
                    .flatten()
            }
            _ => property.clone(),
        };
        self.charge(&[
            Some(type_name.as_str()),
            property.as_deref(),
            key.as_deref(),
        ])?;
        let statics = value
            .map(|(_, statics)| statics)
            .or_else(|| parent.and_then(|(_, _, statics)| statics));
        let index = self.elements.len();
        self.binding_targets.push(target);
        self.elements.push(BamlElement {
            index,
            parent: parent_index,
            depth,
            type_name,
            property,
            role,
            name: None,
            key,
            uid: None,
            connection_id: None,
            properties: Vec::new(),
            content: Vec::new(),
        });
        let position = self.frames.len();
        self.frames.push(Frame::Element { index, statics });
        self.element_frames.push(position);
        Ok(index)
    }

    /// A key or static resource element as the text XAML would spell it.
    fn extension_text(element: &BamlElement) -> String {
        let mut args: Vec<String> = element.content.clone();
        for property in &element.properties {
            args.push(format!(
                "{}={}",
                short_name(&property.property),
                property.value.as_deref().unwrap_or("?")
            ));
        }
        let base = short_name(&element.type_name);
        let trimmed = base.strip_suffix("Extension").unwrap_or(base);
        let name = match trimmed {
            "Type" => "x:Type".to_string(),
            "Static" => "x:Static".to_string(),
            other => other.to_string(),
        };
        if args.is_empty() {
            format!("{{{name}}}")
        } else {
            format!("{{{name} {}}}", args.join(", "))
        }
    }

    /// Close the open element and record what it contributes: a dictionary
    /// key, a static resource's text, a binding, or a resource reference.
    fn close_element(&mut self) -> Result<(), String> {
        if !matches!(self.frames.last(), Some(Frame::Element { .. })) {
            self.unbalanced += 1;
            while !self.frames.is_empty()
                && !matches!(self.frames.last(), Some(Frame::Element { .. }))
            {
                self.frames.pop();
            }
            if self.frames.is_empty() {
                return Ok(());
            }
        }
        let Some(Frame::Element { index, .. }) = self.frames.pop() else {
            return Ok(());
        };
        self.element_frames.pop();
        let role = self.elements[index].role;
        if role == "key" {
            let text = Self::extension_text(&self.elements[index]);
            if let Some(entry) = self.key_section_last() {
                entry.key = Some(text);
            }
            return Ok(());
        }
        if role == "static-resource" {
            let text = self.elements[index]
                .content
                .first()
                .cloned()
                .unwrap_or_else(|| Self::extension_text(&self.elements[index]));
            if let Some(entry) = self.key_section_last() {
                entry.statics.push(text);
            }
            return Ok(());
        }
        let binding_id = self.known.binding;
        let binding_type = self.naming.type_name(-binding_id);
        if self.elements[index].type_name == binding_type {
            let path = self.elements[index]
                .properties
                .iter()
                .find(|property| property.property == "Binding.Path")
                .and_then(|property| property.value.clone())
                .or_else(|| self.elements[index].content.first().cloned());
            let target = self.binding_targets.get(index).cloned().flatten();
            self.charge(&[path.as_deref(), target.as_deref()])?;
            self.bindings.push(Binding {
                element_index: index,
                property: target,
                kind: "Binding",
                path,
            });
            return Ok(());
        }
        let static_id = self.known.static_resource;
        let dynamic_id = self.known.dynamic_resource;
        let static_type = self.naming.type_name(-static_id);
        let dynamic_type = self.naming.type_name(-dynamic_id);
        let type_name = self.elements[index].type_name.clone();
        if type_name == static_type || type_name == dynamic_type {
            let key = self.elements[index].content.first().cloned();
            let property = self.elements[index].property.clone();
            let parent = self.elements[index].parent;
            if let (Some(key), Some(property), Some(parent_index)) = (key, property, parent) {
                self.charge(&[Some(property.as_str()), Some(key.as_str())])?;
                let kind = if type_name == static_type {
                    "StaticResource"
                } else {
                    "DynamicResource"
                };
                self.references.push(ResourceRef {
                    element_index: parent_index,
                    property,
                    kind,
                    key,
                });
            }
        }
        Ok(())
    }

    /// A `PropertyCustom` value as text, by its known serializer.
    fn custom_value(
        &mut self,
        cursor: &mut RecordCursor,
        serializer_id: i16,
    ) -> Result<Option<String>, String> {
        let length = cursor.remaining();
        if serializer_id == self.known.dependency_property_converter {
            if length == 2 {
                let id = cursor.i16()?;
                return Ok(Some(self.naming.property_name(id)));
            }
            let owner = cursor.i16()?;
            let owner_name = self.naming.type_name(owner);
            let string = cursor.string()?;
            return Ok(Some(format!("{}.{}", short_name(&owner_name), string)));
        }
        if serializer_id == self.known.boolean_converter {
            return Ok(if length == 1 {
                Some(if cursor.u8()? == 0 { "False" } else { "True" }.to_string())
            } else {
                None
            });
        }
        if serializer_id == self.known.enum_converter {
            return Ok(if length == 4 {
                Some(cursor.i32()?.to_string())
            } else {
                None
            });
        }
        if serializer_id == self.known.string_converter {
            return Ok(Some(cursor.string()?));
        }
        if serializer_id == self.known.brush_serializer {
            let kind = cursor.u8()?;
            if kind == 1 && length == 5 {
                let value = cursor.u32()?;
                return Ok(Some(format!("#{value:08X}")));
            }
            if kind == 2 {
                return Ok(Some(cursor.string()?));
            }
            return Ok(None);
        }
        Ok(None)
    }

    /// Every key of a finished dictionary must have started a value element.
    fn close_section(section: &DeferredSection) -> Result<(), String> {
        if let Some(missing) = section.keys.iter().find(|entry| !entry.attached) {
            let key = missing.key.as_deref().unwrap_or("(element key)");
            return Err(format!(
                "Dictionary key {key} does not start a value element"
            ));
        }
        Ok(())
    }
}

/// Walk the record stream, filling `state`. Returns the number of records read
/// and the offset just past `DocumentEnd`, where any trailing bytes begin.
fn walk_records(
    bytes: &[u8],
    header: &BamlHeader,
    state: &mut WalkState,
) -> Result<(usize, usize), String> {
    let mut offset = header.records_start;
    let mut records: usize = 0;
    let mut ended = false;

    while offset < bytes.len() {
        records += 1;
        if records > state.limits.max_records {
            return Err(format!(
                "record count exceeds the limit of {}",
                state.limits.max_records
            ));
        }

        let type_id = bytes[offset];
        let Some((name, layout)) = RECORD_LAYOUTS.get(type_id as usize) else {
            return Err(format!("The record type {type_id} is not known"));
        };
        if matches!(layout, RecordLayout::Unknown) {
            return Err(format!("The record type {type_id} is not known"));
        }
        *state.record_counts.entry(*name).or_insert(0) += 1;

        let record_start = offset + 1;
        let mut data_offset = record_start;
        let end = match layout {
            RecordLayout::Fixed(size) => {
                let end = record_start + size;
                if end > bytes.len() {
                    return Err(format!("{name} record is truncated"));
                }
                end
            }
            RecordLayout::Variable => {
                let (size, consumed) = read_int7(bytes, record_start, bytes.len())?;
                if (size as usize) < consumed {
                    return Err(format!("{name} size is too small"));
                }
                let end = record_start + size as usize;
                if end > bytes.len() {
                    return Err(format!("{name} record is truncated"));
                }
                data_offset = record_start + consumed;
                end
            }
            RecordLayout::Unknown => unreachable!(),
        };

        let mut cursor = RecordCursor::new(bytes, data_offset, end, name);

        // Close every deferred section that has already ended.
        while let Some(section) = state.deferred.last() {
            if record_start < section.end {
                break;
            }
            let section = state.deferred.pop().expect("section was just observed");
            WalkState::close_section(&section)?;
        }

        // A deferred section switches from keys to values the first time a
        // record that cannot be a key follows its key list.
        let mut promote_keys: Option<usize> = None;
        if let Some(section) = state.deferred.last() {
            if section.key_depth == 0
                && section.values.is_none()
                && !section.keys.is_empty()
                && !matches!(type_id, 38 | 39 | 40 | 48 | 53 | 54 | 55)
            {
                promote_keys = Some(section.keys.len());
            }
        }
        if promote_keys.is_some() {
            if let Some(section) = state.deferred.last_mut() {
                let mut values = HashMap::new();
                for entry in section.keys.drain(..) {
                    values.insert(record_start as i32 + entry.value_position, entry);
                }
                section.values = Some(values);
            }
        }

        match type_id {
            1 => {
                // DocumentStart
            }
            2 => {
                // DocumentEnd
                ended = true;
            }
            3 => {
                // ElementStart: typeId
                let type_id_value = cursor.i16()?;
                let _ = state.open_element(type_id_value, "element", record_start)?;
            }
            4 => {
                // ElementEnd
                state.close_element()?;
            }
            5 => {
                // Property: attributeId, value
                let attribute_id = cursor.i16()?;
                let value = cursor.string()?;
                let property_name = state.naming.property_name(attribute_id);
                let name_usage = state
                    .naming
                    .declared
                    .attributes
                    .borrow()
                    .get(&attribute_id)
                    .map(|attribute| attribute.usage);
                let names_element = name_usage == Some(3)
                    || property_name == "FrameworkElement.Name"
                    || property_name == "FrameworkContentElement.Name";
                if names_element {
                    if let Some((index, _)) = state.current_element() {
                        state.charge(&[Some(value.as_str())])?;
                        state.elements[index].name = Some(value.clone());
                    }
                }
                state.add_property(property_name, "literal", Some(value), None)?;
            }
            6 => {
                // PropertyCustom: name, serializerId, value
                let attribute_id = cursor.i16()?;
                let property_name = state.naming.property_name(attribute_id);
                let serializer_id = cursor.i16()? & !0x4000i16;
                let value = state.custom_value(&mut cursor, serializer_id)?;
                if value.is_none() {
                    state.undecoded_custom_values += 1;
                }
                let converter = state.naming.type_name(-serializer_id);
                state.add_property(property_name, "custom", value, Some(converter))?;
            }
            7 => {
                // PropertyComplexStart
                if !matches!(state.frames.last(), Some(Frame::Element { .. })) {
                    return Err(format!("{name} does not open inside an element"));
                }
                let property_id = cursor.i16()?;
                let property_name = state.naming.property_name(property_id);
                state.frames.push(Frame::Property { name: property_name });
            }
            8 => {
                // PropertyComplexEnd
                if matches!(state.frames.last(), Some(Frame::Property { .. })) {
                    state.frames.pop();
                } else {
                    state.unbalanced += 1;
                }
            }
            9 => {
                // PropertyArrayStart
                if !matches!(state.frames.last(), Some(Frame::Element { .. })) {
                    return Err(format!("{name} does not open inside an element"));
                }
                let property_id = cursor.i16()?;
                let property_name = state.naming.property_name(property_id);
                state.frames.push(Frame::Property { name: property_name });
            }
            10 => {
                // PropertyArrayEnd
                if matches!(state.frames.last(), Some(Frame::Property { .. })) {
                    state.frames.pop();
                } else {
                    state.unbalanced += 1;
                }
            }
            11 => {
                // PropertyIListStart
                if !matches!(state.frames.last(), Some(Frame::Element { .. })) {
                    return Err(format!("{name} does not open inside an element"));
                }
                let property_id = cursor.i16()?;
                let property_name = state.naming.property_name(property_id);
                state.frames.push(Frame::Property { name: property_name });
            }
            12 => {
                // PropertyIListEnd
                if matches!(state.frames.last(), Some(Frame::Property { .. })) {
                    state.frames.pop();
                } else {
                    state.unbalanced += 1;
                }
            }
            13 => {
                // PropertyIDictionaryStart
                if !matches!(state.frames.last(), Some(Frame::Element { .. })) {
                    return Err(format!("{name} does not open inside an element"));
                }
                let property_id = cursor.i16()?;
                let property_name = state.naming.property_name(property_id);
                state.frames.push(Frame::Property { name: property_name });
            }
            14 => {
                // PropertyIDictionaryEnd
                if matches!(state.frames.last(), Some(Frame::Property { .. })) {
                    state.frames.pop();
                } else {
                    state.unbalanced += 1;
                }
            }
            15 => {
                // LiteralContent
                let value = cursor.string()?;
                state.add_content(value)?;
            }
            16 => {
                // Text
                let value = cursor.string()?;
                state.add_content(value)?;
            }
            17 => {
                // TextWithConverter
                let value = cursor.string()?;
                state.add_content(value)?;
            }
            20 => {
                // XmlnsProperty: prefix, namespace, assembly count, assembly ids
                let prefix = cursor.string()?;
                let namespace = cursor.string()?;
                let count = cursor.i16()?;
                let mut assemblies = Vec::new();
                let mut left = count;
                while left > 0 {
                    let assembly_id = cursor.i16()?;
                    let resolved = state
                        .naming
                        .assembly_name(assembly_id)
                        .unwrap_or_else(|| format!("#assembly{assembly_id}"));
                    assemblies.push(resolved);
                    left -= 1;
                }
                let mut charge_values: Vec<Option<&str>> = Vec::new();
                charge_values.push(Some(prefix.as_str()));
                charge_values.push(Some(namespace.as_str()));
                for name in &assemblies {
                    charge_values.push(Some(name.as_str()));
                }
                state.charge(&charge_values)?;
                state
                    .naming
                    .declared
                    .xml_namespaces
                    .borrow_mut()
                    .push(XmlNamespace {
                        prefix,
                        uri: namespace,
                        assemblies,
                    });
            }
            25 => {
                // DefAttribute: value, directive
                let value = cursor.string()?;
                let directive = state.naming.string_value(cursor.i16()?);
                state.directive_attribute(true, value, directive)?;
            }
            27 => {
                // PIMapping: xmlNamespace, clrNamespace, assemblyId
                let xml_namespace = cursor.string()?;
                let clr_namespace = cursor.string()?;
                let assembly_id = cursor.i16()?;
                let assembly = state.naming.assembly_name(assembly_id);
                let mut charge_values: Vec<Option<&str>> = Vec::new();
                charge_values.push(Some(xml_namespace.as_str()));
                charge_values.push(Some(clr_namespace.as_str()));
                charge_values.push(assembly.as_deref());
                state.charge(&charge_values)?;
                state
                    .naming
                    .declared
                    .clr_mappings
                    .borrow_mut()
                    .push(ClrMapping {
                        xml_namespace,
                        clr_namespace,
                        assembly,
                    });
            }
            28 => {
                // AssemblyInfo
                let id = cursor.i16()?;
                let assembly_name = cursor.string()?;
                state
                    .naming
                    .declared
                    .assemblies
                    .borrow_mut()
                    .insert(id, assembly_name);
            }
            29 | 30 => {
                // TypeInfo / TypeSerializerInfo: typeId, assemblyId, name
                let type_value = cursor.i16()?;
                let assembly_id = cursor.i16()? & 0x0fff;
                let type_name = cursor.string()?;
                state.naming.declared.types.borrow_mut().insert(
                    type_value,
                    DeclaredType {
                        name: type_name,
                        assembly_id,
                    },
                );
            }
            31 => {
                // AttributeInfo: attributeId, ownerTypeId, usage, name
                let attribute_id = cursor.i16()?;
                let owner_type_id = cursor.i16()?;
                let usage = cursor.u8()?;
                let attribute_name = cursor.string()?;
                state.naming.declared.attributes.borrow_mut().insert(
                    attribute_id,
                    DeclaredAttribute {
                        owner_type_id,
                        name: attribute_name,
                        usage: usage as u32,
                    },
                );
            }
            32 => {
                // StringInfo
                let id = cursor.i16()?;
                let value = cursor.string()?;
                state
                    .naming
                    .declared
                    .strings
                    .borrow_mut()
                    .insert(id, value);
            }
            33 => {
                // PropertyStringReference: attributeId, valueId
                let attribute_id = cursor.i16()?;
                let property_name = state.naming.property_name(attribute_id);
                let value_id = cursor.i16()?;
                let value = state.naming.string_value(value_id);
                state.add_property(property_name, "string", Some(value), None)?;
            }
            34 => {
                // PropertyTypeReference: attributeId, typeId
                let attribute_id = cursor.i16()?;
                let property_name = state.naming.property_name(attribute_id);
                let type_id = cursor.i16()?;
                let type_value = state.naming.type_name(type_id);
                let text = format!("{{x:Type {type_value}}}");
                state.add_property(property_name, "type", Some(text), None)?;
            }
            35 => {
                // PropertyWithExtension: propertyId, flags, valueId
                let property = state.naming.property_name(cursor.i16()?);
                let flags = cursor.i16()? as u16;
                let value_id = cursor.i16()?;
                let extension_id = (flags & EXTENSION_ID_MASK) as i16;
                let argument = if flags & STATIC_EXTENSION_VALUE != 0 {
                    format!("{{x:Static {}}}", state.naming.static_member(value_id))
                } else if flags & TYPE_EXTENSION_VALUE != 0 {
                    format!("{{x:Type {}}}", state.naming.type_name(value_id))
                } else if extension_id == state.known.template_binding {
                    state.naming.property_name(value_id)
                } else if extension_id == state.known.static_extension {
                    state.naming.static_member(value_id)
                } else if extension_id == state.known.type_extension {
                    state.naming.type_name(value_id)
                } else {
                    state.naming.string_value(value_id)
                };
                let extension = state.naming.type_name(-(extension_id as i16));
                let label = extension_label(&extension);
                state.add_property(
                    property.clone(),
                    "extension",
                    Some(format!("{{{label} {argument}}}")),
                    Some(extension),
                )?;
                if extension_id == state.known.static_resource {
                    state.reference(&property, "StaticResource", &argument)?;
                } else if extension_id == state.known.dynamic_resource {
                    state.reference(&property, "DynamicResource", &argument)?;
                } else if extension_id == state.known.template_binding {
                    if let Some((index, _)) = state.current_element() {
                        state.charge(&[Some(argument.as_str())])?;
                        state.bindings.push(Binding {
                            element_index: index,
                            property: Some(property),
                            kind: "TemplateBinding",
                            path: Some(argument),
                        });
                    }
                }
            }
            36 => {
                // PropertyWithConverter: attributeId, value, converterTypeId
                let attribute_id = cursor.i16()?;
                let value = cursor.string()?;
                let converter = state.naming.type_name(cursor.i16()?);
                let property = state.naming.property_name(attribute_id);
                let usage = state
                    .naming
                    .declared
                    .attributes
                    .borrow()
                    .get(&attribute_id)
                    .map(|attribute| attribute.usage);
                let names_element = usage == Some(RUNTIME_NAME_USAGE)
                    || property == "FrameworkElement.Name"
                    || property == "FrameworkContentElement.Name";
                if names_element {
                    if let Some((index, _)) = state.current_element() {
                        state.charge(&[Some(value.as_str())])?;
                        state.elements[index].name = Some(value.clone());
                    }
                }
                state.add_property(property, "converted", Some(value), Some(converter))?;
            }
            37 => {
                // DeferableContentStart: size
                let size = cursor.i32()?;
                if size < 0 {
                    return Err("DeferableContentStart size is negative".to_string());
                }
                let section_end = end + size as usize;
                if section_end > bytes.len() {
                    return Err("DeferableContentStart record is truncated".to_string());
                }
                if let Some(outer) = state.deferred.last() {
                    if section_end > outer.end {
                        return Err(
                            "DeferableContentStart is wider than its outer section".to_string()
                        );
                    }
                }
                state.deferred.push(DeferredSection {
                    end: section_end,
                    keys: Vec::new(),
                    key_depth: 0,
                    values: None,
                });
            }
            38 => {
                // DefAttributeKeyString: valueId, valuePosition
                let value_id = cursor.i16()?;
                let value_position = cursor.i32()?;
                let key = state.naming.string_value(value_id);
                if let Some(section) = state.deferred.last_mut() {
                    section.keys.push(KeyEntry {
                        key: Some(key),
                        value_position,
                        statics: Vec::new(),
                        attached: false,
                    });
                }
            }
            39 => {
                // DefAttributeKeyType: typeId, usage, valuePosition
                let type_id = cursor.i16()?;
                let _ = cursor.u8()?;
                let value_position = cursor.i32()?;
                let key = format!("{{x:Type {}}}", state.naming.type_name(type_id));
                if let Some(section) = state.deferred.last_mut() {
                    section.keys.push(KeyEntry {
                        key: Some(key),
                        value_position,
                        statics: Vec::new(),
                        attached: false,
                    });
                }
            }
            40 => {
                // KeyElementStart: typeId, usage, valuePosition
                let type_id = cursor.i16()?;
                let _ = cursor.u8()?;
                let value_position = cursor.i32()?;
                if let Some(section) = state.deferred.last_mut() {
                    section.keys.push(KeyEntry {
                        key: None,
                        value_position,
                        statics: Vec::new(),
                        attached: false,
                    });
                    section.key_depth += 1;
                }
                let _ = state.open_element(type_id, "key", record_start)?;
            }
            41 => {
                // KeyElementEnd
                state.close_element()?;
                if let Some(section) = state.deferred.last_mut() {
                    if section.key_depth > 0 {
                        section.key_depth -= 1;
                    }
                }
            }
            42 => {
                // ConstructorParametersStart
                if !matches!(state.frames.last(), Some(Frame::Element { .. })) {
                    return Err(format!(
                        "{name} does not open directly inside an element"
                    ));
                }
                state.frames.push(Frame::Constructor);
            }
            43 => {
                // ConstructorParametersEnd
                if matches!(state.frames.last(), Some(Frame::Constructor)) {
                    state.frames.pop();
                } else {
                    state.unbalanced += 1;
                }
            }
            44 => {
                // ConstructorParameterType
                let type_value = cursor.i16()?;
                let text = state.naming.type_name(type_value);
                state.add_content(format!("{{x:Type {text}}}"))?;
            }
            45 => {
                // ConnectionId
                let connection = cursor.i32()?;
                if let Some((index, _)) = state.current_element() {
                    state.elements[index].connection_id = Some(connection);
                } else {
                    state.unbalanced += 1;
                }
            }
            47 => {
                // NamedElementStart: typeId
                let type_value = cursor.i16()?;
                let _ = state.open_element(type_value, "element", record_start)?;
            }
            48 => {
                // StaticResourceStart: typeId
                let type_value = cursor.i16()?;
                if let Some(section) = state.deferred.last_mut() {
                    section.key_depth += 1;
                }
                let _ = state.open_element(type_value, "static-resource", record_start)?;
            }
            49 => {
                // StaticResourceEnd
                state.close_element()?;
                if let Some(section) = state.deferred.last_mut() {
                    if section.key_depth > 0 {
                        section.key_depth -= 1;
                    }
                }
            }
            51 => {
                // TextWithId
                let value_id = cursor.i16()?;
                let value = state.naming.string_value(value_id);
                state.add_content(value)?;
            }
            52 => {
                // PresentationOptionsAttribute
                let value = cursor.string()?;
                let directive_id = cursor.i16()?;
                let directive = state.naming.string_value(directive_id);
                state.directive_attribute(false, value, directive)?;
            }
            55 => {
                // OptimizedStaticResource: flags, valueId
                let flags = cursor.u8()?;
                let value_id = cursor.i16()?;
                let key = if flags & OPTIMIZED_TYPE_VALUE != 0 {
                    format!("{{x:Type {}}}", state.naming.type_name(value_id))
                } else if flags & OPTIMIZED_STATIC_VALUE != 0 {
                    format!("{{x:Static {}}}", state.naming.static_member(value_id))
                } else {
                    state.naming.string_value(value_id)
                };
                if let Some(entry) = state.key_section_last() {
                    entry.statics.push(key);
                }
            }
            56 => {
                // PropertyWithStaticResourceId: attributeId, index
                let property_id = cursor.i16()?;
                let static_index = cursor.i16()?;
                let property = state.naming.property_name(property_id);
                let statics = state.current_element().and_then(|(_, statics)| statics.cloned());
                let key = statics
                    .as_ref()
                    .and_then(|statics| {
                        if static_index < 0 {
                            None
                        } else {
                            statics.get(static_index as usize).cloned()
                        }
                    })
                    .unwrap_or_else(|| {
                        state
                            .naming
                            .unresolved
                            .insert(format!("static resource {static_index}"));
                        format!("#staticResource{static_index}")
                    });
                state.add_property(
                    property.clone(),
                    "static-resource",
                    Some(format!("{{StaticResource {key}}}")),
                    None,
                )?;
                state.reference(&property, "StaticResource", &key)?;
            }
            _ => {
                // ContentProperty, XmlAttribute, StaticResourceId, DefTag,
                // EndAttributes, ProcessingInstruction, Comment, LineNumberAndPosition,
                // LinePosition and any record this reader does not act on.
            }
        }

        offset = end;
        if ended {
            break;
        }
    }

    while let Some(section) = state.deferred.pop() {
        WalkState::close_section(&section)?;
    }

    if !ended {
        return Err("The record stream ends before DocumentEnd".to_string());
    }

    Ok((records, offset))
}


// ---------------------------------------------------------------------------
// Document assembly (up_bamlDecoder.ts lines 1020-1091)
// ---------------------------------------------------------------------------

/// Assemble the walk's result into upstream's `BamlDocument` shape: the
/// header, the declared tables, the element tree and the limitations that
/// name what the walk could not resolve.
fn assemble_baml_document(
    path: &str,
    bytes: &[u8],
    header: &BamlHeader,
    records: usize,
    offset: usize,
    state: &mut WalkState,
) -> Result<Json, String> {
    // The declared tables live behind `RefCell` borrows. Clone them out,
    // sorted by identifier, and release every borrow before charging names.
    let mut declared_assemblies: Vec<(i16, String)> = state
        .naming
        .declared
        .assemblies
        .borrow()
        .iter()
        .map(|(id, name)| (*id, name.clone()))
        .collect();
    declared_assemblies.sort_by_key(|(id, _)| *id);
    let mut declared_types: Vec<(i16, String, i16)> = state
        .naming
        .declared
        .types
        .borrow()
        .iter()
        .map(|(id, declared)| (*id, declared.name.clone(), declared.assembly_id))
        .collect();
    declared_types.sort_by_key(|(id, _, _)| *id);
    let declared_xml: Vec<(String, String, Vec<String>)> = state
        .naming
        .declared
        .xml_namespaces
        .borrow()
        .iter()
        .map(|ns| (ns.prefix.clone(), ns.uri.clone(), ns.assemblies.clone()))
        .collect();
    let declared_clr: Vec<(String, String, Option<String>)> = state
        .naming
        .declared
        .clr_mappings
        .borrow()
        .iter()
        .map(|m| (m.xml_namespace.clone(), m.clr_namespace.clone(), m.assembly.clone()))
        .collect();

    // Charge the declaration names the report prints: each assembly name,
    // then each type name with the assembly it belongs to.
    for (_, name) in declared_assemblies.iter() {
        state.charge(&[Some(name.as_str())])?;
    }
    let mut type_assemblies: Vec<(i16, Option<String>)> = Vec::new();
    for (id, name, assembly_id) in declared_types.iter() {
        let assembly_name = state.naming.assembly_name(*assembly_id);
        state.charge(&[Some(name.as_str()), assembly_name.as_deref()])?;
        type_assemblies.push((*id, assembly_name));
    }

    let assemblies_json: Vec<Json> = declared_assemblies
        .iter()
        .map(|(id, name)| {
            plist::obj(vec![("id", plist::n_i64(*id as i64)), ("name", plist::s(name))])
        })
        .collect();
    let types_json: Vec<Json> = declared_types
        .iter()
        .zip(type_assemblies.iter())
        .map(|((id, name, _), (_, assembly))| {
            let assembly = match assembly {
                Some(assembly) => plist::s(assembly),
                None => Json::Null,
            };
            plist::obj(vec![
                ("id", plist::n_i64(*id as i64)),
                ("name", plist::s(name)),
                ("assembly", assembly),
            ])
        })
        .collect();
    let xml_namespaces_json: Vec<Json> = declared_xml
        .iter()
        .map(|(prefix, uri, assemblies)| {
            plist::obj(vec![
                ("prefix", plist::s(prefix)),
                ("namespace", plist::s(uri)),
                ("assemblies", plist::strings(assemblies)),
            ])
        })
        .collect();
    let clr_mappings_json: Vec<Json> = declared_clr
        .iter()
        .map(|(xml_namespace, clr_namespace, assembly)| {
            let assembly = match assembly {
                Some(assembly) => plist::s(assembly),
                None => Json::Null,
            };
            plist::obj(vec![
                ("xml_namespace", plist::s(xml_namespace)),
                ("clr_namespace", plist::s(clr_namespace)),
                ("assembly", assembly),
            ])
        })
        .collect();

    // The element tree, in the field order of the upstream schema.
    let optional_string = |value: &Option<String>| match value {
        Some(text) => plist::s(text),
        None => Json::Null,
    };
    let elements_json: Vec<Json> = state
        .elements
        .iter()
        .map(|element| {
            let properties_json: Vec<Json> = element
                .properties
                .iter()
                .map(|property| {
                    plist::obj(vec![
                        ("property", plist::s(&property.property)),
                        ("value_kind", plist::s(property.value_kind)),
                        ("value", optional_string(&property.value)),
                        ("converter", optional_string(&property.converter)),
                    ])
                })
                .collect();
            plist::obj(vec![
                ("index", plist::n_u64(element.index as u64)),
                (
                    "parent",
                    match element.parent {
                        Some(parent) => plist::n_u64(parent as u64),
                        None => Json::Null,
                    },
                ),
                ("depth", plist::n_u64(element.depth as u64)),
                ("type", plist::s(&element.type_name)),
                ("property", optional_string(&element.property)),
                ("role", plist::s(element.role)),
                ("name", optional_string(&element.name)),
                ("key", optional_string(&element.key)),
                ("uid", optional_string(&element.uid)),
                (
                    "connection_id",
                    match element.connection_id {
                        Some(id) => plist::n_i64(id as i64),
                        None => Json::Null,
                    },
                ),
                ("properties", Json::Arr(properties_json)),
                ("content", plist::strings(&element.content)),
            ])
        })
        .collect();

    let bindings_json: Vec<Json> = state
        .bindings
        .iter()
        .map(|binding| {
            plist::obj(vec![
                ("element", plist::n_u64(binding.element_index as u64)),
                ("property", optional_string(&binding.property)),
                ("kind", plist::s(binding.kind)),
                ("path", optional_string(&binding.path)),
            ])
        })
        .collect();
    let resource_references_json: Vec<Json> = state
        .references
        .iter()
        .map(|reference| {
            plist::obj(vec![
                ("element", plist::n_u64(reference.element_index as u64)),
                ("property", plist::s(&reference.property)),
                ("kind", plist::s(reference.kind)),
                ("key", plist::s(&reference.key)),
            ])
        })
        .collect();
    let record_counts_json = plist::obj(
        state
            .record_counts
            .iter()
            .map(|(name, count)| (*name, plist::n_u64(*count as u64)))
            .collect(),
    );

    // The limitations named in upstream's order, and the omissions the
    // coverage reports: an unresolved name, an unbalanced record or an open
    // scope leaves parts of the tree unattributed.
    let mut limitations_json: Vec<Json> = Vec::new();
    if offset < bytes.len() {
        limitations_json.push(plist::s(&format!(
            "{} byte(s) follow DocumentEnd and were not read.",
            bytes.len() - offset
        )));
    }
    let unresolved_count = state.naming.unresolved.len();
    if unresolved_count > 0 {
        let sample: Vec<&str> = state
            .naming
            .unresolved
            .iter()
            .take(8)
            .map(|name| name.as_str())
            .collect();
        limitations_json.push(plist::s(&format!(
            "{unresolved_count} type, property, string or static resource ID(s) are not declared before use and are shown as #IDs: {}.",
            sample.join(", ")
        )));
    }
    if state.unbalanced > 0 {
        limitations_json.push(plist::s(&format!(
            "{} record(s) end or attach to an element that is not open.",
            state.unbalanced
        )));
    }
    if !state.frames.is_empty() {
        limitations_json.push(plist::s(&format!(
            "{} element or property scope(s) are still open at DocumentEnd.",
            state.frames.len()
        )));
    }
    if state.undecoded_custom_values > 0 {
        limitations_json.push(plist::s(&format!(
            "{} binary-serialized value(s), such as path geometry or point collections, are named by serializer and not decoded.",
            state.undecoded_custom_values
        )));
    }
    let system_keys = state.elements.iter().any(|element| {
        element.properties.iter().any(|property| {
            property
                .value
                .as_deref()
                .map_or(false, |value| value.contains("SystemResourceKey#"))
        })
    });
    if system_keys {
        limitations_json.push(plist::s(
            "WPF system resource keys (SystemColors, SystemFonts, SystemParameters) are shown by their BAML ID, not their name.",
        ));
    }

    // Compiled BAML spells x:Class as the root element's own type, so the
    // root element names the class when its type is declared.
    let root_class: Option<String> = state
        .elements
        .first()
        .map(|root| root.type_name.as_str())
        .filter(|type_name| {
            declared_types
                .iter()
                .any(|(_, name, _)| name.as_str() == *type_name)
        })
        .map(|type_name| type_name.to_string());
    let class_name = match state.class_name.clone().or(root_class) {
        Some(name) => plist::s(&name),
        None => Json::Null,
    };
    let complete = state.naming.unresolved.is_empty()
        && state.unbalanced == 0
        && state.frames.is_empty();
    let artifact_json = plist::obj(vec![
        ("path", plist::s(path)),
        ("sha256", plist::s(&plist::sha256(bytes))),
        ("bytes", plist::n_u64(bytes.len() as u64)),
    ]);
    let format_json = plist::obj(vec![
        ("feature", plist::s("MSBAML")),
        ("reader_version", plist::s(&header.reader_version)),
        ("updater_version", plist::s(&header.updater_version)),
        ("writer_version", plist::s(&header.writer_version)),
    ]);
    let coverage_json = plist::obj(vec![
        (
            "status",
            plist::s(if complete { "complete" } else { "partial" }),
        ),
        ("records", plist::n_u64(records as u64)),
        ("elements", plist::n_u64(state.elements.len() as u64)),
    ]);

    Ok(plist::obj(vec![
        ("artifact", artifact_json),
        ("format", format_json),
        ("known_types_source", plist::s(known::WPF_BAML_KNOWN_SOURCE)),
        ("class_name", class_name),
        ("assemblies", Json::Arr(assemblies_json)),
        ("types", Json::Arr(types_json)),
        ("xml_namespaces", Json::Arr(xml_namespaces_json)),
        ("clr_mappings", Json::Arr(clr_mappings_json)),
        ("elements", Json::Arr(elements_json)),
        ("bindings", Json::Arr(bindings_json)),
        ("resource_references", Json::Arr(resource_references_json)),
        ("record_counts", record_counts_json),
        ("coverage", coverage_json),
        ("limitations", Json::Arr(limitations_json)),
    ]))
}
