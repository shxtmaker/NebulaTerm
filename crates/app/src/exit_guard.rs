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

/// 退出保护流程期间分配给各个受管窗口的遮罩/交互状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExitWindowOverlay {
    /// 主确认/保存窗口（展示退出确认弹窗或保存进度）。
    PrimaryPrompt {
        is_single_window: bool,
        is_update_install: bool,
        saving: bool,
    },
    /// 其余待关闭窗口：只读冻结遮罩，拦截输入并可跳转聚焦主提示窗口。
    FrozenWaiting {
        primary_window_id: u64,
        is_update_install: bool,
        saving: bool,
    },
}

/// 跨窗口/托盘/更新安装前统一退出协调状态机。
#[derive(Debug, Clone)]
pub struct ExitCoordinator {
    state: CoordinatorState,
    discard_confirmed: bool,
}

impl Default for ExitCoordinator {
    fn default() -> Self {
        Self {
            state: CoordinatorState::Idle,
            discard_confirmed: false,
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
        self.discard_confirmed = false;
    }

    /// 返回给定受管窗口在当前退出保护周期内应当展示的遮罩状态：
    /// - `AllWindows` 进入 `AwaitingChoice`/`Saving` 后，主提示/保存窗口展示操作弹窗，其余所有窗口显示只读冻结遮罩；
    /// - `SingleWindow` 仅锁定目标窗口自身；
    /// - `Idle`/`Proceeding` 解除全部遮罩。
    pub fn window_overlay(&self, window_id: u64) -> Option<ExitWindowOverlay> {
        let (target, primary_window_id, saving) = match &self.state {
            CoordinatorState::AwaitingChoice {
                target,
                prompt_window_id,
                ..
            } => (*target, *prompt_window_id, false),
            CoordinatorState::Saving {
                target,
                current_window_id,
                ..
            } => (*target, *current_window_id, true),
            CoordinatorState::Idle | CoordinatorState::Proceeding => return None,
        };
        match target {
            ExitTarget::SingleWindow {
                window_id: target_id,
            } => (window_id == target_id).then_some(ExitWindowOverlay::PrimaryPrompt {
                is_single_window: true,
                is_update_install: false,
                saving,
            }),
            ExitTarget::AllWindows { trigger } => {
                let is_update_install = trigger == ExitTrigger::UpdateInstall;
                if window_id == primary_window_id {
                    Some(ExitWindowOverlay::PrimaryPrompt {
                        is_single_window: false,
                        is_update_install,
                        saving,
                    })
                } else {
                    Some(ExitWindowOverlay::FrozenWaiting {
                        primary_window_id,
                        is_update_install,
                        saving,
                    })
                }
            }
        }
    }

    /// 队列清空准备放行前的全窗口脏态终检：
    /// - 若用户显式选择了 `DiscardAndProceed`，直接放行；
    /// - 否则重扫目标范围内的全部脏/保存中编辑器；一旦发现新增未保存修改，立即中止本次放行并回退至 `AwaitingChoice`。
    pub fn try_finalize(
        &mut self,
        target: ExitTarget,
        fresh_dirty: Vec<DirtyEditorRef>,
    ) -> ExitDecision {
        if self.discard_confirmed {
            self.discard_confirmed = false;
            return ExitDecision::Proceed;
        }
        let scoped_dirty: Vec<DirtyEditorRef> = match target {
            ExitTarget::SingleWindow { window_id } => fresh_dirty
                .into_iter()
                .filter(|d| d.window_id == window_id)
                .collect(),
            ExitTarget::AllWindows { .. } => fresh_dirty,
        };
        if scoped_dirty.is_empty() {
            return ExitDecision::Proceed;
        }
        let primary = scoped_dirty
            .iter()
            .find(|editor| !editor.was_hidden)
            .cloned()
            .unwrap_or_else(|| scoped_dirty[0].clone());
        let prompt_window_id = primary.window_id;
        let restore_hidden = primary.was_hidden;
        let dirty_count = scoped_dirty.len();
        self.state = CoordinatorState::AwaitingChoice {
            target,
            prompt_window_id,
            dirty_windows: scoped_dirty,
        };
        ExitDecision::PromptUser {
            prompt_window_id,
            restore_hidden,
            dirty_count,
            primary_editor: primary,
        }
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
        self.discard_confirmed = false;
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
            self.discard_confirmed = false;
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
        self.discard_confirmed = false;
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
                self.discard_confirmed = false;
                self.state = CoordinatorState::Idle;
                Some(ExitStep::Aborted {
                    focus_window_id: None,
                    error: None,
                })
            }
            ExitChoice::DiscardAndProceed => {
                self.discard_confirmed = true;
                self.state = match target {
                    ExitTarget::AllWindows { .. } => CoordinatorState::Proceeding,
                    ExitTarget::SingleWindow { .. } => CoordinatorState::Idle,
                };
                Some(ExitStep::Proceed(target))
            }
            ExitChoice::SaveAndProceed => {
                self.discard_confirmed = false;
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

    #[test]
    fn m07_global_exit_freezes_secondary_windows_and_cancel_releases_all() {
        let mut coord = ExitCoordinator::default();

        // 单窗口关闭仅锁定目标窗口，不冻结其他窗口
        let _ = coord.begin_single_window_close(1, Some(dirty(1, false, "a.conf")));
        assert_eq!(
            coord.window_overlay(1),
            Some(ExitWindowOverlay::PrimaryPrompt {
                is_single_window: true,
                is_update_install: false,
                saving: false,
            })
        );
        assert_eq!(coord.window_overlay(2), None);
        let _ = coord.handle_choice(ExitChoice::Cancel);
        assert_eq!(coord.window_overlay(1), None);

        // 全局退出（AllWindows）：主确认窗口展示弹窗，其余窗口全部收到只读冻结遮罩
        let _ = coord.begin_app_exit(ExitTrigger::TrayQuit, vec![dirty(1, false, "a.conf")]);
        assert_eq!(
            coord.window_overlay(1),
            Some(ExitWindowOverlay::PrimaryPrompt {
                is_single_window: false,
                is_update_install: false,
                saving: false,
            })
        );
        assert_eq!(
            coord.window_overlay(2),
            Some(ExitWindowOverlay::FrozenWaiting {
                primary_window_id: 1,
                is_update_install: false,
                saving: false,
            })
        );

        // 进入 Saving 阶段，窗口 2 依然保持只读冻结遮罩且标记 saving = true
        let _ = coord.handle_choice(ExitChoice::SaveAndProceed);
        assert_eq!(
            coord.window_overlay(1),
            Some(ExitWindowOverlay::PrimaryPrompt {
                is_single_window: false,
                is_update_install: false,
                saving: true,
            })
        );
        assert_eq!(
            coord.window_overlay(2),
            Some(ExitWindowOverlay::FrozenWaiting {
                primary_window_id: 1,
                is_update_install: false,
                saving: true,
            })
        );

        // 保存失败中止后，全窗口遮罩统一解除
        let _ = coord.on_save_finished(1, Err("disk full".into()));
        assert_eq!(coord.window_overlay(1), None);
        assert_eq!(coord.window_overlay(2), None);
    }

    #[test]
    fn m07_final_rescan_intercepts_new_dirty_edits_and_allows_exit_after_second_save() {
        let mut coord = ExitCoordinator::default();
        let target = ExitTarget::AllWindows {
            trigger: ExitTrigger::TrayQuit,
        };

        // 窗口 1 有未保存改动，触发“保存并退出”
        let _ = coord.begin_app_exit(ExitTrigger::TrayQuit, vec![dirty(1, false, "a.conf")]);
        assert_eq!(
            coord.handle_choice(ExitChoice::SaveAndProceed),
            Some(ExitStep::SaveWindow {
                window_id: 1,
                restore_hidden: false,
            })
        );
        assert_eq!(
            coord.on_save_finished(1, Ok(())),
            Some(ExitStep::Proceed(target))
        );

        // 终检重扫发现窗口 2 在期间新增了脏改动（或窗口 1 在保存途中继续输入）：必须拦截退出并回退至 AwaitingChoice
        let intercepted = coord.try_finalize(target, vec![dirty(2, false, "late-edit.conf")]);
        assert_eq!(
            intercepted,
            ExitDecision::PromptUser {
                prompt_window_id: 2,
                restore_hidden: false,
                dirty_count: 1,
                primary_editor: dirty(2, false, "late-edit.conf"),
            }
        );
        assert!(!coord.is_proceeding());
        assert_eq!(
            coord.window_overlay(1),
            Some(ExitWindowOverlay::FrozenWaiting {
                primary_window_id: 2,
                is_update_install: false,
                saving: false,
            })
        );

        // 再次选择“保存并退出”，保存窗口 2 后终检重扫无脏编辑 -> 正常放行退出
        assert_eq!(
            coord.handle_choice(ExitChoice::SaveAndProceed),
            Some(ExitStep::SaveWindow {
                window_id: 2,
                restore_hidden: false,
            })
        );
        assert_eq!(
            coord.on_save_finished(2, Ok(())),
            Some(ExitStep::Proceed(target))
        );
        assert_eq!(
            coord.try_finalize(target, Vec::new()),
            ExitDecision::Proceed
        );
        assert!(coord.is_proceeding());
    }

    #[test]
    fn m07_discard_and_proceed_skips_final_rescan_cleanly() {
        let mut coord = ExitCoordinator::default();
        let target = ExitTarget::AllWindows {
            trigger: ExitTrigger::UpdateInstall,
        };
        let _ = coord.begin_app_exit(
            ExitTrigger::UpdateInstall,
            vec![dirty(1, false, "a.conf"), dirty(2, false, "b.conf")],
        );
        assert_eq!(
            coord.handle_choice(ExitChoice::DiscardAndProceed),
            Some(ExitStep::Proceed(target))
        );
        // 放弃更改并退出必须跳过终检直接放行
        assert_eq!(
            coord.try_finalize(
                target,
                vec![dirty(1, false, "a.conf"), dirty(2, false, "b.conf")]
            ),
            ExitDecision::Proceed
        );
        assert!(coord.is_proceeding());
    }
}
