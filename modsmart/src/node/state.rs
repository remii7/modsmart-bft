#[cfg(test)]
use mockall::automock;

pub type CommandResult = Vec<u8>;

/// Models the app state to which a replica will forward client commands.
#[cfg_attr(test, automock)]
pub trait State {
    fn execute(&mut self, command: &[u8]) -> CommandResult;
}
