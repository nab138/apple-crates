// The macros reach plist through this crate, so callers don't need to import it.
#[doc(hidden)]
pub use plist;

#[macro_export]
macro_rules! dict {
    {
        $($key:literal : $value:expr),* $(,)?
    } => {{
        let mut dict = $crate::plist::Dictionary::new();
        $(
            dict.insert(
                $key.to_string(),
                $crate::plist::Value::from($value),
            );
        )*
        dict
    }};
}

#[macro_export]
macro_rules! array {
    [
        $($value:expr),* $(,)?
    ] => {{
        vec![
            $($crate::plist::Value::from($value),)*
        ]
    }};
}
