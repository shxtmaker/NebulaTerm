/// 统一退出协调器的触发来源。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTrigger {
    /// 对某个窗口执行真正关闭（非最小化到托盘）。
    WindowClose { window_id: u64 },
    /// 托盘菜单点击「退出」。
    TrayQuit,
    /// 点击「立即安装更新」准备退出以拉起安装器。
    UpdateInstall,
}

/// 窗口关闭请求路由决策（保留“关闭最后窗口最小化至托盘”不作为退出）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowCloseRouting {
    MinimizeToTray,
    CloseSingleWindow { window_id: u64 },
    QuitApp,
}

/// 存在未保存修改（或正在保存中）的远程编辑器快照。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirtyEditorRef {
    pub window_id: u64,
    pub was_hidden: bool,
    pub file_name: String,
    pub remote_path: String,
    pub host_label: String,
}

/// 退出协调目标范围。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitTarget {
    SingleWindow { window_id: u64 },
    AllWindows { trigger: ExitTrigger },
}

/// 触发退出检查后的初始决策。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitDecision {
    Proceed,
    PromptUser {
        prompt_window_id: u64,
        restore_hidden: bool,
        dirty_count: usize,
        primary_editor: DirtyEditorRef,
    },
    Busy,
}

/// 用户在统一退出确认框中的选择。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitChoice {
    SaveAndProceed,
    DiscardAndProceed,
    Cancel,
}

/// 状态机推进后的下一步动作指令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExitStep {
    Proceed(ExitTarget),
    SaveWindow {
        window_id: u64,
        restore_hidden: bool,
    },
    Aborted {
        focus_window_id: Option<u64>,
        error: Option<String>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum CoordinatorState {
    Idle,
    AwaitingChoice {
        target: ExitTarget,
        prompt_window_id: u64,
        dirty_windows: Vec<DirtyEditorRef>,
    },
    Saving {
        target: ExitTarget,
        current_window_id: u64,
        remaining_windows: Vec<DirtyEditorRef>,
    },
    Proceeding,
}

/// 跨窗口/托盘/更新安装前统一退出协调状态机。
#[derive(Debug, Clone)]
pub struct ExitCoordinator {
    state: CoordinatorState,
}

impl Default for ExitCoordinator {
    fn default() -> Self {
        Self {
            state: CoordinatorState::Idle,
        }
    }
}

impl ExitCoordinator {
    /// 统一窗口关闭路由：保留“关闭最后一个窗口隐藏至托盘”不作为退出；仅在真正关闭或退出时进入未保存保护。
    pub fn route_window_close(
        keep_alive: bool,
        has_tray: bool,
        visible_count: usize,
        total_windows: usize,
        window_id: u64,
    ) -> WindowCloseRouting {
        if keep_alive && has_tray && visible_count <= 1 {
            WindowCloseRouting::MinimizeToTray
        } else if total_windows > 1 {
            WindowCloseRouting::CloseSingleWindow { window_id }
        } else {
            WindowCloseRouting::QuitApp
        }
    }

    pub fn is_proceeding(&self) -> bool {
        matches!(self.state, CoordinatorState::Proceeding)
    }

    pub fn is_busy(&self) -> bool {
        !matches!(self.state, CoordinatorState::Idle)
    }

    pub fn prompt_target(&self) -> Option<ExitTarget> {
        match &self.state {
            CoordinatorState::AwaitingChoice { target, .. } => Some(*target),
            CoordinatorState::Saving { target, .. } => Some(*target),
            _ => None,
        }
    }

    pub fn prompt_window_id(&self) -> Option<u64> {
        match &self.state {
            CoordinatorState::AwaitingChoice {
                prompt_window_id, ..
            } => Some(*prompt_window_id),
            CoordinatorState::Saving {
                current_window_id, ..
            } => Some(*current_window_id),
            _ => None,
        }
    }

    pub fn reset(&mut self) {
        self.state = CoordinatorState::Idle;
    }

    pub fn begin_single_window_close(
        &mut self,
        window_id: u64,
        dirty_editor: Option<DirtyEditorRef>,
    ) -> ExitDecision {
        if self.is_proceeding() {
            return ExitDecision::Proceed;
        }
        if let CoordinatorState::AwaitingChoice {
            prompt_window_id,
            dirty_windows,
            ..
        } = &self.state
        {
            if let Some(primary) = dirty_windows
                .iter()
                .find(|e| e.window_id == *prompt_window_id)
            {
                return ExitDecision::PromptUser {
                    prompt_window_id: *prompt_window_id,
                    restore_hidden: primary.was_hidden,
                    dirty_count: dirty_windows.len(),
                    primary_editor: primary.clone(),
                };
            }
            return ExitDecision::Busy;
        }
        if !matches!(self.state, CoordinatorState::Idle) {
            return ExitDecision::Busy;
        }
        let Some(editor) = dirty_editor else {
            return ExitDecision::Proceed;
        };
        let restore_hidden = editor.was_hidden;
        let primary = editor.clone();
        self.state = CoordinatorState::AwaitingChoice {
            target: ExitTarget::SingleWindow { window_id },
            prompt_window_id: window_id,
            dirty_windows: vec![editor],
        };
        ExitDecision::PromptUser {
            prompt_window_id: window_id,
            restore_hidden,
            dirty_count: 1,
            primary_editor: primary,
        }
    }

    pub fn begin_app_exit(
        &mut self,
        trigger: ExitTrigger,
        dirty_editors: Vec<DirtyEditorRef>,
    ) -> ExitDecision {
        if self.is_proceeding() {
            return ExitDecision::Proceed;
        }
        if let CoordinatorState::AwaitingChoice {
            prompt_window_id,
            dirty_windows,
            ..
        } = &self.state
        {
            if let Some(primary) = dirty_windows
                .iter()
                .find(|e| e.window_id == *prompt_window_id)
            {
                return ExitDecision::PromptUser {
                    prompt_window_id: *prompt_window_id,
                    restore_hidden: primary.was_hidden,
                    dirty_count: dirty_windows.len(),
                    primary_editor: primary.clone(),
                };
            }
            return ExitDecision::Busy;
        }
        if !matches!(self.state, CoordinatorState::Idle) {
            return ExitDecision::Busy;
        }
        if dirty_editors.is_empty() {
            self.state = CoordinatorState::Proceeding;
            return ExitDecision::Proceed;
        }
        // 优先选择仍可见的脏窗口作为提示载体；若所有脏窗口均已隐藏于托盘，则挑选首个隐藏窗口恢复置前。
        let primary = dirty_editors
            .iter()
            .find(|editor| !editor.was_hidden)
            .cloned()
            .unwrap_or_else(|| dirty_editors[0].clone());
        let prompt_window_id = primary.window_id;
        let restore_hidden = primary.was_hidden;
        let dirty_count = dirty_editors.len();
        self.state = CoordinatorState::AwaitingChoice {
            target: ExitTarget::AllWindows { trigger },
            prompt_window_id,
            dirty_windows: dirty_editors,
        };
        ExitDecision::PromptUser {
            prompt_window_id,
            restore_hidden,
            dirty_count,
            primary_editor: primary,
        }
    }

    pub fn handle_choice(&mut self, choice: ExitChoice) -> Option<ExitStep> {
        let prev = std::mem::replace(&mut self.state, CoordinatorState::Idle);
        let CoordinatorState::AwaitingChoice {
            target,
            prompt_window_id,
            mut dirty_windows,
        } = prev
        else {
            self.state = prev;
            return None;
        };
        match choice {
            ExitChoice::Cancel => {
                self.state = CoordinatorState::Idle;
                Some(ExitStep::Aborted {
                    focus_window_id: None,
                    error: None,
                })
            }
            ExitChoice::DiscardAndProceed => {
                self.state = match target {
                    ExitTarget::AllWindows { .. } => CoordinatorState::Proceeding,
                    ExitTarget::SingleWindow { .. } => CoordinatorState::Idle,
                };
                Some(ExitStep::Proceed(target))
            }
            ExitChoice::SaveAndProceed => {
                if dirty_windows.is_empty() {
                    self.state = match target {
                        ExitTarget::AllWindows { .. } => CoordinatorState::Proceeding,
                        ExitTarget::SingleWindow { .. } => CoordinatorState::Idle,
                    };
                    return Some(ExitStep::Proceed(target));
                }
                if let Some(idx) = dirty_windows
                    .iter()
                    .position(|editor| editor.window_id == prompt_window_id)
                    && idx > 0
                {
                    let preferred = dirty_windows.remove(idx);
                    dirty_windows.insert(0, preferred);
                }
                let first = dirty_windows.remove(0);
                let first_id = first.window_id;
                let restore_hidden = first.was_hidden;
                self.state = CoordinatorState::Saving {
                    target,
                    current_window_id: first_id,
                    remaining_windows: dirty_windows,
                };
                Some(ExitStep::SaveWindow {
                    window_id: first_id,
                    restore_hidden,
                })
            }
        }
    }

    pub fn on_save_finished(
        &mut self,
        window_id: u64,
        result: Result<(), String>,
    ) -> Option<ExitStep> {
        let prev = std::mem::replace(&mut self.state, CoordinatorState::Idle);
        let CoordinatorState::Saving {
            target,
            current_window_id,
            mut remaining_windows,
        } = prev
        else {
            self.state = prev;
            return None;
        };
        if current_window_id != window_id {
            self.state = CoordinatorState::Saving {
                target,
                current_window_id,
                remaining_windows,
            };
            return None;
        }
        if let Err(error) = result {
            self.state = CoordinatorState::Idle;
            return Some(ExitStep::Aborted {
                focus_window_id: Some(window_id),
                error: Some(error),
            });
        }
        if remaining_windows.is_empty() {
            self.state = match target {
                ExitTarget::AllWindows { .. } => CoordinatorState::Proceeding,
                ExitTarget::SingleWindow { .. } => CoordinatorState::Idle,
            };
            return Some(ExitStep::Proceed(target));
        }
        let next = remaining_windows.remove(0);
        let next_id = next.window_id;
        let restore_hidden = next.was_hidden;
        self.state = CoordinatorState::Saving {
            target,
            current_window_id: next_id,
            remaining_windows,
        };
        Some(ExitStep::SaveWindow {
            window_id: next_id,
            restore_hidden,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dirty(window_id: u64, was_hidden: bool, file_name: &str) -> DirtyEditorRef {
        DirtyEditorRef {
            window_id,
            was_hidden,
            file_name: file_name.to_owned(),
            remote_path: format!("/etc/{file_name}"),
            host_label: "prod-1".to_owned(),
        }
    }

    #[test]
    fn route_window_close_preserves_minimize_to_tray_as_non_exit() {
        assert_eq!(
            ExitCoordinator::route_window_close(true, true, 1, 1, 10),
            WindowCloseRouting::MinimizeToTray
        );
        assert_eq!(
            ExitCoordinator::route_window_close(true, true, 2, 2, 10),
            WindowCloseRouting::CloseSingleWindow { window_id: 10 }
        );
        assert_eq!(
            ExitCoordinator::route_window_close(false, true, 1, 1, 10),
            WindowCloseRouting::QuitApp
        );
        assert_eq!(
            ExitCoordinator::route_window_close(true, false, 1, 1, 10),
            WindowCloseRouting::QuitApp
        );
    }

    #[test]
    fn single_window_close_blocks_dirty_saves_and_cancels_cleanly() {
        let mut coord = ExitCoordinator::default();
        assert_eq!(
            coord.begin_single_window_close(1, None),
            ExitDecision::Proceed
        );
        assert!(!coord.is_busy());

        // 1. 取消退出路径：恢复空闲，不关闭。
        let decision = coord.begin_single_window_close(1, Some(dirty(1, false, "nginx.conf")));
        assert!(matches!(
            decision,
            ExitDecision::PromptUser {
                prompt_window_id: 1,
                restore_hidden: false,
                dirty_count: 1,
                ..
            }
        ));
        assert_eq!(
            coord.handle_choice(ExitChoice::Cancel),
            Some(ExitStep::Aborted {
                focus_window_id: None,
                error: None
            })
        );
        assert!(!coord.is_busy());

        // 2. 保存成功退出路径。
        let _ = coord.begin_single_window_close(1, Some(dirty(1, false, "nginx.conf")));
        assert_eq!(
            coord.handle_choice(ExitChoice::SaveAndProceed),
            Some(ExitStep::SaveWindow {
                window_id: 1,
                restore_hidden: false
            })
        );
        assert_eq!(
            coord.on_save_finished(1, Ok(())),
            Some(ExitStep::Proceed(ExitTarget::SingleWindow { window_id: 1 }))
        );
        assert!(!coord.is_proceeding());
    }

    #[test]
    fn tray_quit_restores_hidden_dirty_window_and_saves_multiple_windows() {
        let mut coord = ExitCoordinator::default();
        // 窗口 1 不可见/已隐藏在托盘，窗口 2 亦隐藏且均存在 dirty 编辑器。
        let decision = coord.begin_app_exit(
            ExitTrigger::TrayQuit,
            vec![dirty(7, true, "a.conf"), dirty(9, false, "b.conf")],
        );
        assert_eq!(
            decision,
            ExitDecision::PromptUser {
                prompt_window_id: 9,
                restore_hidden: false,
                dirty_count: 2,
                primary_editor: dirty(9, false, "b.conf"),
            }
        );

        // 全部窗口均为隐藏状态时，必须恢复隐藏窗口置前。
        coord.reset();
        let hidden_only =
            coord.begin_app_exit(ExitTrigger::TrayQuit, vec![dirty(7, true, "a.conf")]);
        assert_eq!(
            hidden_only,
            ExitDecision::PromptUser {
                prompt_window_id: 7,
                restore_hidden: true,
                dirty_count: 1,
                primary_editor: dirty(7, true, "a.conf"),
            }
        );

        // 两个窗口依次保存成功后才能退出。
        coord.reset();
        let _ = coord.begin_app_exit(
            ExitTrigger::TrayQuit,
            vec![dirty(7, true, "a.conf"), dirty(9, false, "b.conf")],
        );
        assert_eq!(
            coord.handle_choice(ExitChoice::SaveAndProceed),
            Some(ExitStep::SaveWindow {
                window_id: 9,
                restore_hidden: false
            })
        );
        assert_eq!(
            coord.on_save_finished(9, Ok(())),
            Some(ExitStep::SaveWindow {
                window_id: 7,
                restore_hidden: true
            })
        );
        assert_eq!(
            coord.on_save_finished(7, Ok(())),
            Some(ExitStep::Proceed(ExitTarget::AllWindows {
                trigger: ExitTrigger::TrayQuit
            }))
        );
        assert!(coord.is_proceeding());
    }

    #[test]
    fn update_install_save_failure_aborts_exit_and_discard_proceeds() {
        let mut coord = ExitCoordinator::default();

        // 更新前无脏编辑器可直接放行。
        assert_eq!(
            coord.begin_app_exit(ExitTrigger::UpdateInstall, Vec::new()),
            ExitDecision::Proceed
        );
        assert!(coord.is_proceeding());
        coord.reset();

        // 更新前存在脏编辑器，保存失败时必须中止退出并定位失败窗口。
        let _ = coord.begin_app_exit(
            ExitTrigger::UpdateInstall,
            vec![dirty(3, false, "app.env"), dirty(4, true, "db.env")],
        );
        assert_eq!(
            coord.handle_choice(ExitChoice::SaveAndProceed),
            Some(ExitStep::SaveWindow {
                window_id: 3,
                restore_hidden: false
            })
        );
        assert_eq!(
            coord.on_save_finished(3, Ok(())),
            Some(ExitStep::SaveWindow {
                window_id: 4,
                restore_hidden: true
            })
        );
        assert_eq!(
            coord.on_save_finished(4, Err("SFTP permission denied".into())),
            Some(ExitStep::Aborted {
                focus_window_id: Some(4),
                error: Some("SFTP permission denied".into()),
            })
        );
        assert!(!coord.is_proceeding());
        assert!(!coord.is_busy());

        // 放弃更改并更新退出路径。
        let _ = coord.begin_app_exit(ExitTrigger::UpdateInstall, vec![dirty(4, false, "db.env")]);
        assert_eq!(
            coord.handle_choice(ExitChoice::DiscardAndProceed),
            Some(ExitStep::Proceed(ExitTarget::AllWindows {
                trigger: ExitTrigger::UpdateInstall
            }))
        );
        assert!(coord.is_proceeding());
    }
}
