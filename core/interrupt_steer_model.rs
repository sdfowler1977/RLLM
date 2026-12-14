//! Typed control for an active run.
//!
//! Interrupt marks the run and keeps the transcript lines that were passed in.
//! Steer appends owner text and does not change the phase. Continue resumes
//! the same run. The result never carries a pending review or an ask.
//!
//! `stands_down` matches `permissions::stands_down` for this tool when the
//! call has no review-required path. YOLO stands down for a mutating call.
//! Limited stands down only for the read. Review does not. The control itself
//! still does not create a pending review in any mode.

pub const MAX_NOTE: usize = 4096;
pub const MAX_NOTES: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    Interrupted,
}

impl Phase {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Interrupted => "interrupted",
        }
    }

    pub fn parse(value: &str) -> Self {
        match value {
            "interrupted" => Self::Interrupted,
            _ => Self::Running,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Interrupt,
    Continue,
    Steer,
    Status,
}

impl Action {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "interrupt",
            Self::Continue => "continue",
            Self::Steer => "steer",
            Self::Status => "status",
        }
    }

    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "interrupt" => Some(Self::Interrupt),
            "continue" => Some(Self::Continue),
            "steer" => Some(Self::Steer),
            "status" => Some(Self::Status),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Review,
    Limited,
    Yolo,
}

/// Same branch as the product permission check for a tool that is not a web
/// call, not a core query, and has no review-required path.
pub fn stands_down(mode: Mode, action: Action) -> bool {
    match mode {
        Mode::Yolo => true,
        Mode::Limited => action == Action::Status,
        Mode::Review => false,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Control {
    pub phase: Phase,
    pub active: bool,
    pub transcript: Vec<String>,
    pub notes: Vec<String>,
}

impl Control {
    pub fn idle() -> Self {
        Self {
            phase: Phase::Running,
            active: false,
            transcript: Vec::new(),
            notes: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn running(transcript: Vec<String>) -> Self {
        Self {
            phase: Phase::Running,
            active: true,
            transcript,
            notes: Vec::new(),
        }
    }

    #[cfg(test)]
    pub fn context_text(&self) -> String {
        let mut parts = self.transcript.clone();
        parts.extend(self.notes.iter().cloned());
        parts.join("\n")
    }

    pub fn apply(
        &mut self,
        action: Action,
        transcript: &[String],
        note: Option<&str>,
        mode: Mode,
    ) -> Result<Outcome, String> {
        let before = self.clone();
        let result = self.apply_inner(action, transcript, note);
        if result.is_err() {
            *self = before;
        }
        result.map(|mut outcome| {
            outcome.stands_down = stands_down(mode, action);
            outcome.mutating = action != Action::Status;
            outcome.pending = false;
            outcome.ask = false;
            outcome
        })
    }

    fn apply_inner(
        &mut self,
        action: Action,
        transcript: &[String],
        note: Option<&str>,
    ) -> Result<Outcome, String> {
        match action {
            Action::Status => Ok(self.finish(false)),
            Action::Interrupt => {
                if !self.active {
                    return Err("No active run to interrupt".into());
                }
                self.phase = Phase::Interrupted;
                self.transcript = transcript.to_vec();
                Ok(self.finish(false))
            }
            Action::Continue => {
                if self.phase != Phase::Interrupted {
                    return Err("The run is not interrupted".into());
                }
                self.phase = Phase::Running;
                self.transcript = transcript.to_vec();
                Ok(self.finish(true))
            }
            Action::Steer => {
                if !self.active {
                    return Err("No active run to steer".into());
                }
                let text = clean_note(note.unwrap_or(""))?;
                if self.notes.len() >= MAX_NOTES {
                    return Err(format!("The active run already has {MAX_NOTES} owner instructions"));
                }
                self.transcript = transcript.to_vec();
                self.notes.push(text);
                Ok(self.finish(false))
            }
        }
    }

    fn finish(&self, resumed: bool) -> Outcome {
        Outcome {
            phase: self.phase,
            transcript: self.transcript.clone(),
            notes: self.notes.clone(),
            resumed,
            pending: false,
            ask: false,
            stands_down: false,
            mutating: false,
        }
    }
}

fn clean_note(value: &str) -> Result<String, String> {
    let note = value.trim();
    if note.is_empty() || note.len() > MAX_NOTE || note.contains('\0') {
        return Err(format!("Steer text must contain 1–{MAX_NOTE} bytes"));
    }
    Ok(note.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Outcome {
    pub phase: Phase,
    pub transcript: Vec<String>,
    pub notes: Vec<String>,
    pub resumed: bool,
    pub pending: bool,
    pub ask: bool,
    pub stands_down: bool,
    pub mutating: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> (Control, Vec<String>) {
        let transcript = vec!["user: start the ledger".to_string(), "assistant: working".to_string()];
        (Control::running(transcript.clone()), transcript)
    }

    #[test]
    fn interrupt_flips_state() {
        let (mut control, transcript) = sample();
        assert_eq!(control.phase, Phase::Running);
        let outcome = control
            .apply(Action::Interrupt, &transcript, None, Mode::Yolo)
            .unwrap();
        assert_eq!(outcome.phase, Phase::Interrupted);
        assert_eq!(control.phase, Phase::Interrupted);
        assert_eq!(control.transcript, transcript);
        assert_eq!(outcome.transcript, transcript);

        let again = control
            .apply(Action::Interrupt, &transcript, None, Mode::Yolo)
            .unwrap();
        assert_eq!(again.phase, Phase::Interrupted);
        assert_eq!(again.transcript, transcript);

        let mut idle = Control::idle();
        let error = idle
            .apply(Action::Interrupt, &transcript, None, Mode::Yolo)
            .unwrap_err();
        assert!(error.contains("No active run"), "{error}");
        assert_eq!(idle.phase, Phase::Running);
        assert!(idle.transcript.is_empty());
    }

    #[test]
    fn steer_appends_text() {
        let (mut control, transcript) = sample();
        let outcome = control
            .apply(Action::Steer, &transcript, Some("  Check the margin  "), Mode::Yolo)
            .unwrap();
        assert_eq!(outcome.notes, vec!["Check the margin".to_string()]);
        assert_eq!(outcome.transcript, transcript);
        assert_eq!(control.phase, Phase::Running);
        assert!(control.context_text().contains("user: start the ledger"));
        assert!(control.context_text().contains("Check the margin"));

        control
            .apply(Action::Steer, &transcript, Some("Then stop"), Mode::Yolo)
            .unwrap();
        assert_eq!(control.notes.len(), 2);
        assert_eq!(control.notes[0], "Check the margin");
        assert_eq!(control.notes[1], "Then stop");
        assert_eq!(control.transcript, transcript);

        let saved = control.clone();
        let empty = control.apply(Action::Steer, &transcript, Some("   "), Mode::Yolo);
        assert!(empty.is_err());
        assert_eq!(control, saved);
        let nul = control.apply(Action::Steer, &transcript, Some("bad\0note"), Mode::Yolo);
        assert!(nul.is_err());
        assert_eq!(control, saved);
    }

    #[test]
    fn continue_resumes() {
        let (mut control, transcript) = sample();
        let early = control.apply(Action::Continue, &transcript, None, Mode::Yolo);
        assert!(early.is_err());
        assert_eq!(control.phase, Phase::Running);
        assert_eq!(control.transcript, transcript);

        control
            .apply(Action::Interrupt, &transcript, None, Mode::Yolo)
            .unwrap();
        control
            .apply(Action::Steer, &transcript, Some("Check the margin"), Mode::Yolo)
            .unwrap();
        let outcome = control
            .apply(Action::Continue, &transcript, None, Mode::Yolo)
            .unwrap();
        assert_eq!(outcome.phase, Phase::Running);
        assert!(outcome.resumed);
        assert_eq!(outcome.transcript, transcript);
        assert_eq!(control.transcript, transcript);
        assert_eq!(control.notes, vec!["Check the margin".to_string()]);
        assert_eq!(control.phase, Phase::Running);
    }

    #[test]
    fn yolo_stands_down() {
        assert!(stands_down(Mode::Yolo, Action::Interrupt));
        assert!(stands_down(Mode::Yolo, Action::Steer));
        assert!(stands_down(Mode::Yolo, Action::Continue));
        assert!(!stands_down(Mode::Review, Action::Interrupt));
        assert!(stands_down(Mode::Limited, Action::Status));
        assert!(!stands_down(Mode::Limited, Action::Steer));

        let (mut control, transcript) = sample();
        let outcome = control
            .apply(Action::Interrupt, &transcript, None, Mode::Yolo)
            .unwrap();
        assert!(outcome.mutating);
        assert!(outcome.stands_down);
        assert!(!outcome.pending);
        assert!(!outcome.ask);
        assert_eq!(outcome.phase, Phase::Interrupted);
        assert_eq!(outcome.transcript, transcript);
    }

    #[test]
    fn does_not_create_pending_or_ask() {
        let (mut control, transcript) = sample();
        let steps = [
            (Action::Interrupt, None),
            (Action::Steer, Some("Check the margin")),
            (Action::Continue, None),
        ];
        for (action, note) in steps {
            let outcome = control
                .apply(action, &transcript, note, Mode::Review)
                .unwrap();
            assert!(!outcome.pending, "{action:?}");
            assert!(!outcome.ask, "{action:?}");
            assert!(!outcome.stands_down, "{action:?}");
        }
        assert_eq!(control.phase, Phase::Running);
        assert_eq!(control.transcript, transcript);
        assert_eq!(control.notes, vec!["Check the margin".to_string()]);
    }
}
