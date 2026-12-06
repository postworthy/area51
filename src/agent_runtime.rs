//! Runtime-specific dispatch over an already authenticated broker connection.

pub trait AgentRuntime<Broker> {
    type Output;
    type Error;

    /// Carry out the selected protocol using capabilities prepared by the caller.
    /// The caller owns admission, workload registration and terminal publication.
    fn dispatch(self, broker: &mut Broker) -> Result<Self::Output, Self::Error>;
}
