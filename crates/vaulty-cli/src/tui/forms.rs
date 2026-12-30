use std::collections::BTreeMap;
use std::fmt;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use zeroize::{Zeroize, Zeroizing};

use crate::asset_commands::AssetFileSummary;

/// Extracted value of a single field when a [`FormModal`] is submitted.
#[derive(Clone, PartialEq, Eq)]
pub enum FormValue {
    Text(String),
    Secret(Zeroizing<String>),
    Bool(bool),
    Selected(String),
    List(Vec<String>),
}

impl FormValue {
    #[must_use]
    pub fn as_text(&self) -> Option<&str> {
        match self {
            Self::Text(s) | Self::Selected(s) => Some(s.as_str()),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_secret(&self) -> Option<&Zeroizing<String>> {
        match self {
            Self::Secret(s) => Some(s),
            _ => None,
        }
    }

    #[must_use]
    pub fn as_bool(&self) -> bool {
        match self {
            Self::Bool(b) => *b,
            _ => false,
        }
    }

    #[must_use]
    pub fn into_list(self) -> Vec<String> {
        match self {
            Self::List(v) => v,
            _ => Vec::new(),
        }
    }
}

impl fmt::Debug for FormValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => f.debug_tuple("Text").field(s).finish(),
            Self::Secret(_) => f.write_str("Secret([REDACTED])"),
            Self::Bool(b) => f.debug_tuple("Bool").field(b).finish(),
            Self::Selected(s) => f.debug_tuple("Selected").field(s).finish(),
            Self::List(v) => f.debug_tuple("List").field(v).finish(),
        }
    }
}

/// Interactive backing state for a single field inside [`FormModal`].
pub enum FormFieldKind {
    Text(String),
    MaskedText(Zeroizing<String>),
    Toggle(bool),
    Select { options: Vec<String>, index: usize },
    CsvList(String),
}

impl FormFieldKind {
    pub fn clear_sensitive(&mut self) {
        if let Self::MaskedText(buf) = self {
            buf.zeroize();
        }
    }

    #[must_use]
    pub fn display_value(&self) -> String {
        match self {
            Self::Text(s) | Self::CsvList(s) => s.clone(),
            Self::MaskedText(s) => "*".repeat(s.chars().count()),
            Self::Toggle(b) => {
                if *b {
                    "[x] yes".to_string()
                } else {
                    "[ ] no".to_string()
                }
            }
            Self::Select { options, index } => {
                let current = options.get(*index).map(String::as_str).unwrap_or("-");
                format!("< {current} >")
            }
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        match self {
            Self::Text(s) | Self::CsvList(s) => s.trim().is_empty(),
            Self::MaskedText(s) => s.is_empty(),
            Self::Toggle(_) => false,
            Self::Select { options, .. } => options.is_empty(),
        }
    }

    fn take_value(&mut self) -> FormValue {
        match self {
            Self::Text(s) => FormValue::Text(s.trim().to_string()),
            Self::MaskedText(s) => FormValue::Secret(std::mem::take(s)),
            Self::Toggle(b) => FormValue::Bool(*b),
            Self::Select { options, index } => FormValue::Selected(
                options
                    .get(*index)
                    .cloned()
                    .unwrap_or_default(),
            ),
            Self::CsvList(s) => FormValue::List(parse_csv_list(s)),
        }
    }
}

impl Drop for FormFieldKind {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

impl fmt::Debug for FormFieldKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => f.debug_tuple("Text").field(s).finish(),
            Self::MaskedText(s) => f
                .debug_struct("MaskedText")
                .field("value", &"[REDACTED]")
                .field("len", &s.len())
                .finish(),
            Self::Toggle(b) => f.debug_tuple("Toggle").field(b).finish(),
            Self::Select { options, index } => f
                .debug_struct("Select")
                .field("options", options)
                .field("index", index)
                .finish(),
            Self::CsvList(s) => f.debug_tuple("CsvList").field(s).finish(),
        }
    }
}

/// Single labeled row inside a [`FormModal`].
#[derive(Debug)]
pub struct FormField {
    pub id: String,
    pub label: String,
    pub hint: String,
    pub required: bool,
    pub kind: FormFieldKind,
}

impl FormField {
    #[must_use]
    pub fn text(
        id: impl Into<String>,
        label: impl Into<String>,
        value: impl Into<String>,
        required: bool,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            hint: hint.into(),
            required,
            kind: FormFieldKind::Text(value.into()),
        }
    }

    #[must_use]
    pub fn secret(
        id: impl Into<String>,
        label: impl Into<String>,
        required: bool,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            hint: hint.into(),
            required,
            kind: FormFieldKind::MaskedText(Zeroizing::new(String::new())),
        }
    }

    #[must_use]
    pub fn toggle(
        id: impl Into<String>,
        label: impl Into<String>,
        value: bool,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            hint: hint.into(),
            required: false,
            kind: FormFieldKind::Toggle(value),
        }
    }

    #[must_use]
    pub fn select(
        id: impl Into<String>,
        label: impl Into<String>,
        options: Vec<String>,
        selected: usize,
        hint: impl Into<String>,
    ) -> Self {
        let index = if options.is_empty() {
            0
        } else {
            selected.min(options.len() - 1)
        };
        Self {
            id: id.into(),
            label: label.into(),
            hint: hint.into(),
            required: false,
            kind: FormFieldKind::Select { options, index },
        }
    }

    #[must_use]
    pub fn csv(
        id: impl Into<String>,
        label: impl Into<String>,
        value: impl Into<String>,
        required: bool,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            id: id.into(),
            label: label.into(),
            hint: hint.into(),
            required,
            kind: FormFieldKind::CsvList(value.into()),
        }
    }
}

/// Semantic identifier of a [`FormModal`] used when routing submitted values.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormKind {
    AddServer,
    EditServer { server_name: String },
    ImportServers,
    ConnectClient { client_id: String },
    PairCloud,
    AddSecret,
    EditSecret { namespace: String, key: String },
    CreateProfile,
    SetToolRule { profile_name: String },
    AddAsset,
    SyncAssets,
    ImportAssets,
    InstallHub { entry_id: String },
}

/// Result of handling a key event inside [`FormModal`].
pub enum FormKeyResult {
    KeepOpen,
    Cancel,
    Submit {
        kind: FormKind,
        values: BTreeMap<String, FormValue>,
    },
}

impl fmt::Debug for FormKeyResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeepOpen => f.write_str("KeepOpen"),
            Self::Cancel => f.write_str("Cancel"),
            Self::Submit { kind, values } => f
                .debug_struct("Submit")
                .field("kind", kind)
                .field("values", values)
                .finish(),
        }
    }
}

/// Generic multi-field modal form supporting text, masked secrets, toggles, selects, and CSV lists.
#[derive(Debug)]
pub struct FormModal {
    pub title: String,
    pub kind: FormKind,
    pub fields: Vec<FormField>,
    pub focus: usize,
    pub error: Option<String>,
}

impl FormModal {
    #[must_use]
    pub fn new(title: impl Into<String>, kind: FormKind, fields: Vec<FormField>) -> Self {
        Self {
            title: title.into(),
            kind,
            fields,
            focus: 0,
            error: None,
        }
    }

    pub fn clear_sensitive(&mut self) {
        for field in &mut self.fields {
            field.kind.clear_sensitive();
        }
    }

    pub fn handle_key(&mut self, key: KeyEvent) -> FormKeyResult {
        if self.fields.is_empty() {
            return if matches!(key.code, KeyCode::Esc | KeyCode::Enter) {
                FormKeyResult::Cancel
            } else {
                FormKeyResult::KeepOpen
            };
        }

        match key.code {
            KeyCode::Esc => {
                self.clear_sensitive();
                FormKeyResult::Cancel
            }
            KeyCode::Tab | KeyCode::Down => {
                self.focus = (self.focus + 1) % self.fields.len();
                self.error = None;
                FormKeyResult::KeepOpen
            }
            KeyCode::BackTab | KeyCode::Up => {
                self.focus = if self.focus == 0 {
                    self.fields.len() - 1
                } else {
                    self.focus - 1
                };
                self.error = None;
                FormKeyResult::KeepOpen
            }
            KeyCode::Enter => {
                for field in &self.fields {
                    if field.required && field.kind.is_empty() {
                        self.error = Some(format!("'{}' is required", field.label));
                        return FormKeyResult::KeepOpen;
                    }
                }
                let mut values = BTreeMap::new();
                for field in &mut self.fields {
                    values.insert(field.id.clone(), field.kind.take_value());
                }
                FormKeyResult::Submit {
                    kind: self.kind.clone(),
                    values,
                }
            }
            KeyCode::Backspace => {
                if let Some(field) = self.fields.get_mut(self.focus) {
                    match &mut field.kind {
                        FormFieldKind::Text(s) | FormFieldKind::CsvList(s) => {
                            s.pop();
                        }
                        FormFieldKind::MaskedText(s) => {
                            s.pop();
                        }
                        FormFieldKind::Toggle(_) | FormFieldKind::Select { .. } => {}
                    }
                    self.error = None;
                }
                FormKeyResult::KeepOpen
            }
            KeyCode::Left => {
                if let Some(field) = self.fields.get_mut(self.focus) {
                    match &mut field.kind {
                        FormFieldKind::Toggle(b) => *b = !*b,
                        FormFieldKind::Select { options, index } if !options.is_empty() => {
                            *index = if *index == 0 {
                                options.len() - 1
                            } else {
                                *index - 1
                            };
                        }
                        _ => {}
                    }
                    self.error = None;
                }
                FormKeyResult::KeepOpen
            }
            KeyCode::Right => {
                if let Some(field) = self.fields.get_mut(self.focus) {
                    match &mut field.kind {
                        FormFieldKind::Toggle(b) => *b = !*b,
                        FormFieldKind::Select { options, index } if !options.is_empty() => {
                            *index = (*index + 1) % options.len();
                        }
                        _ => {}
                    }
                    self.error = None;
                }
                FormKeyResult::KeepOpen
            }
            KeyCode::Char(' ') => {
                if let Some(field) = self.fields.get_mut(self.focus) {
                    match &mut field.kind {
                        FormFieldKind::Toggle(b) => *b = !*b,
                        FormFieldKind::Select { options, index } => {
                            if !options.is_empty() {
                                *index = (*index + 1) % options.len();
                            }
                        }
                        FormFieldKind::Text(s) | FormFieldKind::CsvList(s) => s.push(' '),
                        FormFieldKind::MaskedText(s) => s.push(' '),
                    }
                    self.error = None;
                }
                FormKeyResult::KeepOpen
            }
            KeyCode::Char(c)
                if !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                if let Some(field) = self.fields.get_mut(self.focus) {
                    match &mut field.kind {
                        FormFieldKind::Text(s) | FormFieldKind::CsvList(s) => s.push(c),
                        FormFieldKind::MaskedText(s) => s.push(c),
                        FormFieldKind::Toggle(_) | FormFieldKind::Select { .. } => {}
                    }
                    self.error = None;
                }
                FormKeyResult::KeepOpen
            }
            _ => FormKeyResult::KeepOpen,
        }
    }
}

impl Drop for FormModal {
    fn drop(&mut self) {
        self.clear_sensitive();
    }
}

/// Semantic target of a [`ConfirmModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfirmKind {
    RemoveServer { name: String },
    DisconnectClient { client_id: String },
    RevokeCloudClient { client_id: String },
    DeleteSecret { namespace: String, key: String },
    RemoveProfile { name: String },
    UninstallAsset { asset_id: String },
    RemoveAsset { asset_id: String },
    StopDaemon,
}

/// Confirmation dialog with an optional boolean toggle (e.g. `Also uninstall from clients`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfirmModal {
    pub title: String,
    pub message: String,
    pub kind: ConfirmKind,
    pub option_label: Option<String>,
    pub option_checked: bool,
}

impl ConfirmModal {
    #[must_use]
    pub fn simple(
        title: impl Into<String>,
        message: impl Into<String>,
        kind: ConfirmKind,
    ) -> Self {
        Self {
            title: title.into(),
            message: message.into(),
            kind,
            option_label: None,
            option_checked: false,
        }
    }

    #[must_use]
    pub fn with_option(
        mut self,
        label: impl Into<String>,
        default_checked: bool,
    ) -> Self {
        self.option_label = Some(label.into());
        self.option_checked = default_checked;
        self
    }
}

/// Entry displayed inside [`SelectModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectOption {
    pub value: String,
    pub label: String,
    pub checked: bool,
}

/// Semantic target of a [`SelectModal`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectKind {
    PullAssetSource { asset_id: String },
    ToggleProfileServer { profile_name: String },
    ToggleProfileAsset { profile_name: String },
}

/// Generic list selector modal supporting optional check marks for membership toggles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectModal {
    pub title: String,
    pub kind: SelectKind,
    pub options: Vec<SelectOption>,
    pub selected: usize,
}

impl SelectModal {
    #[must_use]
    pub fn new(title: impl Into<String>, kind: SelectKind, options: Vec<SelectOption>) -> Self {
        Self {
            title: title.into(),
            kind,
            options,
            selected: 0,
        }
    }
}

/// Modal inspecting the encrypted file tree and optional UTF-8 content of an asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssetInspectModal {
    pub asset_id: String,
    pub sensitive: bool,
    pub reveal_sensitive: bool,
    pub files: Vec<AssetFileSummary>,
    pub selected: usize,
    pub loading: bool,
    pub preview_rel_path: Option<String>,
    pub preview_content: Option<String>,
    pub preview_scroll: usize,
    pub error: Option<String>,
}

impl AssetInspectModal {
    #[must_use]
    pub fn new(asset_id: String, sensitive: bool) -> Self {
        Self {
            asset_id,
            sensitive,
            reveal_sensitive: false,
            files: Vec::new(),
            selected: 0,
            loading: true,
            preview_rel_path: None,
            preview_content: None,
            preview_scroll: 0,
            error: None,
        }
    }
}

/// Scrollable contextual keyboard shortcut overlay (`?`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HelpModal {
    pub scroll: usize,
}

/// Parses a comma-separated list into trimmed, non-empty items.
#[must_use]
pub fn parse_csv_list(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .collect()
}

/// Parses whitespace-separated CLI arguments (respecting simple single/double quotes).
#[must_use]
pub fn parse_arg_list(raw: &str) -> Vec<String> {
    let mut args = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut in_token = false;

    for ch in raw.chars() {
        match quote {
            Some(q) if ch == q => {
                quote = None;
            }
            Some(_) => {
                current.push(ch);
                in_token = true;
            }
            None if ch == '\'' || ch == '"' => {
                quote = Some(ch);
                in_token = true;
            }
            None if ch.is_whitespace() => {
                if in_token {
                    args.push(std::mem::take(&mut current));
                    in_token = false;
                }
            }
            None => {
                current.push(ch);
                in_token = true;
            }
        }
    }

    if in_token {
        args.push(current);
    }
    args
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crossterm::event::KeyEventKind;

    fn press(code: KeyCode) -> KeyEvent {
        KeyEvent::new_with_kind(code, KeyModifiers::NONE, KeyEventKind::Press)
    }

    #[test]
    fn form_modal_navigates_validates_masks_and_submits() {
        let mut form = FormModal::new(
            "Add Secret",
            FormKind::AddSecret,
            vec![
                FormField::text("key", "Key", "", true, ""),
                FormField::select(
                    "kind",
                    "Kind",
                    vec!["user".into(), "infra".into()],
                    0,
                    "",
                ),
                FormField::secret("value", "Value", true, ""),
                FormField::toggle("block_images", "Block images", true, ""),
                FormField::csv("tags", "Tags", "", false, ""),
            ],
        );

        // Missing required key fails validation.
        assert!(matches!(form.handle_key(press(KeyCode::Enter)), FormKeyResult::KeepOpen));
        assert!(form.error.as_deref().unwrap().contains("Key"));

        // Type key, switch to kind, select infra, type secret, toggle block_images, add tags.
        for c in "MY_KEY".chars() {
            form.handle_key(press(KeyCode::Char(c)));
        }
        form.handle_key(press(KeyCode::Tab));
        form.handle_key(press(KeyCode::Char(' ')));
        form.handle_key(press(KeyCode::Tab));
        for c in "s3cr3t!".chars() {
            form.handle_key(press(KeyCode::Char(c)));
        }

        // Debug must never leak masked value.
        let dbg = format!("{form:?}");
        assert!(!dbg.contains("s3cr3t!"));
        assert!(dbg.contains("[REDACTED]"));
        assert_eq!(form.fields[2].kind.display_value(), "*******");

        form.handle_key(press(KeyCode::Tab));
        form.handle_key(press(KeyCode::Char(' '))); // toggle -> false
        form.handle_key(press(KeyCode::Tab));
        for c in "a, b, , c".chars() {
            form.handle_key(press(KeyCode::Char(c)));
        }

        let res = form.handle_key(press(KeyCode::Enter));
        match res {
            FormKeyResult::Submit { kind, mut values } => {
                assert_eq!(kind, FormKind::AddSecret);
                assert_eq!(values["key"].as_text(), Some("MY_KEY"));
                assert_eq!(values["kind"].as_text(), Some("infra"));
                assert_eq!(values["value"].as_secret().unwrap().as_str(), "s3cr3t!");
                assert!(!values["block_images"].as_bool());
                assert_eq!(
                    values.remove("tags").unwrap().into_list(),
                    vec!["a", "b", "c"]
                );
            }
            _ => panic!("expected submit"),
        }
        // Secret field buffer cleared on submit.
        assert!(form.fields[2].kind.is_empty());
    }

    #[test]
    fn parses_arg_list_with_quotes() {
        assert_eq!(
            parse_arg_list(r#"-y "@acme/mcp" --msg 'hello world' --flag"#),
            vec!["-y", "@acme/mcp", "--msg", "hello world", "--flag"]
        );
        assert_eq!(parse_csv_list("one, two , ,three"), vec!["one", "two", "three"]);
    }
}
