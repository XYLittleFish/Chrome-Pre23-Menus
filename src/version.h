#pragma once

#ifndef MOD_VERSION
#define MOD_VERSION "159.0.8154.59"
#endif

namespace mod_meta {

inline constexpr const char* kVersion = MOD_VERSION;
inline constexpr const wchar_t* kChromeExeName = L"chrome.exe";
inline constexpr const wchar_t* kChromeDllName = L"chrome.dll";
inline constexpr const wchar_t* kIniFileName = L"chrome_pre23_menus.ini";
inline constexpr const wchar_t* kLogFileName = L"chrome_pre23_menus.log";
inline constexpr const wchar_t* kIniSection = L"Pre23Menus";

}  // namespace mod_meta
