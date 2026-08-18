#[cfg(test)]
use mockall::automock;

pub type Command = Vec<u8>;
pub type CommandResult = Vec<u8>;

/// Models the app state replicas will forward client commands to.
#[cfg_attr(test, automock)]
pub trait State {
    /// Executes the given command on this state, provided it is valid with respect to the
    /// underlying service.
    fn execute(&mut self, command: &Command) -> CommandResult;

    /// Returns `true` if the given command is valid with respect to the underlying service, `false`
    /// otherwise.
    fn is_command_valid(&self, command: &Command) -> bool;
}
