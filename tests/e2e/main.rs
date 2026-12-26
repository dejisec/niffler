//! The binary as its users run it: a real process, a real terminal, real signals and files.
//! What needs none of that is tested beside the code.
#![cfg(unix)]

mod export;
mod help;
mod project;
mod pty;
mod scan;
mod serve;
mod shell;
mod support;
mod terminal;
