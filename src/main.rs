#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use ferrumfs::ui::FerrumApp;

fn main() -> iced::Result {
    iced::daemon(FerrumApp::title, FerrumApp::update, FerrumApp::view)
        .subscription(FerrumApp::subscription)
        .theme(FerrumApp::theme)
        .run_with(FerrumApp::new)
}
