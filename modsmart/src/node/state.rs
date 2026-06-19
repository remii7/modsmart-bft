#[cfg(test)]
use mockall::automock;

pub type CommandResult = Vec<u8>;

#[cfg_attr(test, automock)]
pub trait State {
    fn execute(&self, command: &[u8]) -> CommandResult;
}
