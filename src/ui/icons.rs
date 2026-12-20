use iced::widget::svg::{self, Handle, Svg};
use iced::{Color, Length};

macro_rules! icon_fn {
    ($name:ident, $path:literal) => {
        pub fn $name(size: f32, color: Color) -> Svg<'static> {
            let handle = Handle::from_memory(include_bytes!($path).as_slice());
            iced::widget::svg(handle)
                .width(Length::Fixed(size))
                .height(Length::Fixed(size))
                .style(move |_theme, _status| svg::Style { color: Some(color) })
        }
    };
}

icon_fn!(folder, "../../assets/icons/folder.svg");
icon_fn!(file, "../../assets/icons/file.svg");
icon_fn!(server, "../../assets/icons/server.svg");
icon_fn!(lock, "../../assets/icons/lock.svg");
icon_fn!(unlock, "../../assets/icons/unlock.svg");
icon_fn!(terminal, "../../assets/icons/terminal.svg");
icon_fn!(import, "../../assets/icons/import.svg");
icon_fn!(moon, "../../assets/icons/moon.svg");
icon_fn!(sun, "../../assets/icons/sun.svg");
icon_fn!(refresh, "../../assets/icons/refresh.svg");
icon_fn!(arrow_up, "../../assets/icons/arrow-up.svg");
icon_fn!(trash, "../../assets/icons/trash.svg");
icon_fn!(folder_plus, "../../assets/icons/folder-plus.svg");
icon_fn!(chevron_up, "../../assets/icons/chevron-up.svg");
icon_fn!(chevron_down, "../../assets/icons/chevron-down.svg");
icon_fn!(close, "../../assets/icons/x.svg");
icon_fn!(settings, "../../assets/icons/settings.svg");
icon_fn!(info, "../../assets/icons/info.svg");
