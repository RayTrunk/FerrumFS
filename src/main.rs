#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use iced::{Size, window};

use ferrumfs::ui::FerrumApp;

fn load_window_icon() -> Option<window::Icon> {
    let rgba = include_bytes!("../assets/ferrumfs-64.rgba").to_vec();
    window::icon::from_rgba(rgba, 64, 64).ok()
}

fn main() -> iced::Result {
    ferrumfs::core::update::cleanup_old_binary();
    iced::application(FerrumApp::title, FerrumApp::update, FerrumApp::view)
        .subscription(FerrumApp::subscription)
        .theme(FerrumApp::theme)
        .window(window::Settings {
            size: Size::new(1240.0, 780.0),
            min_size: Some(Size::new(900.0, 560.0)),
            icon: load_window_icon(),
            ..Default::default()
        })
        .run_with(FerrumApp::new)
}
