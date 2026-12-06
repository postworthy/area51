//! Live protected Native authority at each boundary in the worker lifecycle.

use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    sync::Arc,
};

use area51::capsule::TaskCapsule;

use crate::{
    Result,
    director::VerifiedStateLease,
    ledger::Ledger,
    package_release::{self, InstalledGeneration, ReleasePurpose},
    poc::managed_inference::{ManagedRunGate, PublicationLease},
    responses::SubscriptionApproval,
};

use super::{ReviewedDeployment, authority};
use crate::conformance::{VerifiedNativeInstallation, activation};

pub(crate) struct ProtectedRun {
    deployment: ReviewedDeployment,
    state: PathBuf,
    assignment: u32,
    inference: i64,
    issuance: [u8; 16],
    pub(crate) installation: VerifiedNativeInstallation,
    authority: RefCell<authority::Channel>,
    pending_launch: RefCell<Option<authority::CurrentResponse>>,
    pending_disclosure: RefCell<Option<(i64, authority::CurrentResponse)>>,
    pending_publication: RefCell<Option<(i64, authority::CurrentResponse)>>,
}

pub(crate) struct ReviewFiles<'a> {
    pub(crate) publisher: &'a Path,
    pub(crate) reviewer: &'a Path,
    pub(crate) review: &'a Path,
    pub(crate) signature: &'a Path,
    pub(crate) qualification: &'a Path,
}

impl ProtectedRun {
    pub(crate) fn open(
        state: &Path,
        assignment: u32,
        inference: i64,
        files: ReviewFiles<'_>,
        descriptor: i32,
    ) -> Result<Self> {
        let authority = authority::Channel::inherited(descriptor)?;
        let deployment = ReviewedDeployment::open(
            files.publisher,
            files.reviewer,
            files.review,
            files.signature,
            files.qualification,
        )?;
        let disclosure = activation::Disclosure {
            assignment,
            inference,
            execution: None,
        };
        let expected = deployment.observe(state, Some(&disclosure))?;
        let activation = expected
            .activation
            .ok_or("protected Native activation is required")?;
        Ok(Self {
            state: deployment.review.state.clone(),
            deployment,
            assignment,
            inference,
            issuance: activation.issuance,
            installation: expected.installation,
            authority: RefCell::new(authority),
            pending_launch: RefCell::new(None),
            pending_disclosure: RefCell::new(None),
            pending_publication: RefCell::new(None),
        })
    }

    fn authorize(
        &self,
        boundary: &'static str,
        execution: Option<i64>,
        payload_sha256: &str,
    ) -> Result<authority::CurrentResponse> {
        self.installation.generation.require_current()?;
        let disclosure = activation::Disclosure {
            assignment: self.assignment,
            inference: self.inference,
            execution,
        };
        let (observed, response) = self.deployment.confirm(
            &self.state,
            Some(&disclosure),
            &mut self.authority.borrow_mut(),
            Some(authority::Operation {
                boundary,
                payload_sha256,
            }),
        )?;
        if observed
            .activation
            .is_none_or(|activation| activation.issuance != self.issuance)
            || observed.installation.manifest_digest != self.installation.manifest_digest
            || observed.installation.path != self.installation.path
        {
            return Err("protected Native deployment or activation changed during the run".into());
        }
        self.installation.generation.require_current()?;
        response.require_current()?;
        Ok(response)
    }

    fn local_activation(
        &self,
        lease: &VerifiedStateLease,
        execution: Option<i64>,
    ) -> Result<activation::VerifiedActivation> {
        lease.require_current()?;
        if lease.identity != self.deployment.review.director {
            return Err("Director identity changed before protected Native operation".into());
        }
        let ledger = Ledger::open_director_read_only(&lease.path)?;
        let disclosure = activation::Disclosure {
            assignment: self.assignment,
            inference: self.inference,
            execution,
        };
        let activation = activation::require_current(
            &ledger,
            &lease.path,
            lease.identity,
            &disclosure,
            &self.deployment.digest,
        )?;
        if activation.issuance != self.issuance {
            return Err("protected Director activation changed before the operation".into());
        }
        self.installation.generation.require_current()?;
        Ok(activation)
    }

    fn require_live_channel(&self) -> Result<()> {
        let channel = self
            .authority
            .try_borrow()
            .map_err(|_| "protected Native authority channel is in another exchange")?;
        super::require_live_channel(&channel)
    }

    fn local_lease(
        &self,
        execution: Option<i64>,
        response: Option<authority::CurrentResponse>,
    ) -> Result<ProtectedLocalLease<'_>> {
        let director = VerifiedStateLease::acquire(&self.state, false)?;
        let activation = self.local_activation(&director, execution)?;
        self.deployment.require_current_network_scope()?;
        self.require_live_channel()?;
        if let Some(response) = &response {
            response.require_current()?;
        }
        Ok(ProtectedLocalLease {
            run: self,
            director,
            _installation: Arc::clone(&self.installation.generation),
            response,
            expires_at: activation.expires_at,
        })
    }
}

impl ManagedRunGate for ProtectedRun {
    fn authorize_launch(
        &self,
        installation: &VerifiedNativeInstallation,
        capsule: &TaskCapsule,
        approval: &SubscriptionApproval,
    ) -> Result<()> {
        self.pending_launch.borrow_mut().take();
        if installation.purpose != ReleasePurpose::Protected
            || installation.manifest_digest != self.installation.manifest_digest
            || !Arc::ptr_eq(&installation.generation, &self.installation.generation)
            || capsule.assignment() != self.assignment
            || !approval.is_protected_native()
        {
            return Err(
                "protected Native launch differs from its reviewed deployment or Assignment".into(),
            );
        }
        let reviewed = approval.review()?;
        let ledger = Ledger::open_director_read_only(&self.state)?;
        if ledger.protected_native_recipient_review(self.inference, capsule, None)?
            != reviewed.as_bytes()
        {
            return Err(
                "protected Native recipient differs from the selected inference approval".into(),
            );
        }
        let response = self.authorize("worker-start", None, &super::digest(reviewed.as_bytes()))?;
        *self.pending_launch.borrow_mut() = Some(response);
        Ok(())
    }

    fn launch_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        let response = self
            .pending_launch
            .borrow_mut()
            .take()
            .ok_or("protected Native launch has no current authority response")?;
        Ok(Box::new(self.local_lease(None, Some(response))?))
    }

    fn authorize_disclosure(&self, execution: i64, request: &[u8]) -> Result<()> {
        self.pending_disclosure.borrow_mut().take();
        let response = self.authorize("inference", Some(execution), &super::digest(request))?;
        *self.pending_disclosure.borrow_mut() = Some((execution, response));
        Ok(())
    }

    fn disclosure_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        let (execution, response) = self
            .pending_disclosure
            .borrow_mut()
            .take()
            .ok_or("protected Native inference has no current authority response")?;
        Ok(Box::new(self.local_lease(Some(execution), Some(response))?))
    }

    fn knowledge_lease(&self, execution: i64) -> Result<Box<dyn PublicationLease + '_>> {
        Ok(Box::new(self.local_lease(Some(execution), None)?))
    }

    fn authorize_publication(&self, execution: i64, artifact_sha256: [u8; 32]) -> Result<()> {
        self.pending_publication.borrow_mut().take();
        let response = self.authorize(
            "publication",
            Some(execution),
            &package_release::digest_hex(&artifact_sha256),
        )?;
        *self.pending_publication.borrow_mut() = Some((execution, response));
        Ok(())
    }

    fn publication_lease(&self) -> Result<Box<dyn PublicationLease + '_>> {
        let (execution, response) = self
            .pending_publication
            .borrow_mut()
            .take()
            .ok_or("protected Native publication has no current authority response")?;
        Ok(Box::new(self.local_lease(Some(execution), Some(response))?))
    }
}

struct ProtectedLocalLease<'run> {
    run: &'run ProtectedRun,
    director: VerifiedStateLease,
    _installation: Arc<InstalledGeneration>,
    response: Option<authority::CurrentResponse>,
    expires_at: u64,
}

impl PublicationLease for ProtectedLocalLease<'_> {
    fn require_guest_staging(&self, execution: i64) -> Result<()> {
        self.run.local_activation(&self.director, Some(execution))?;
        self.run.deployment.require_current_network_scope()?;
        if self.response.is_none() || !self.require_current() {
            return Err(
                "protected Native launch authority is no longer current before guest staging"
                    .into(),
            );
        }
        Ok(())
    }

    fn require_inference_dispatch(&self) -> Result<()> {
        self.run.deployment.require_current_network_scope()?;
        if self.response.is_none() || !self.require_current() {
            return Err("protected Native inference authority expired before dispatch".into());
        }
        Ok(())
    }

    fn require_current(&self) -> bool {
        // The two leases exclude cooperating replacement and revocation. Sample
        // clocks and channel readiness without blocking in the SQL transaction.
        self.run.require_live_channel().is_ok()
            && self
                .response
                .as_ref()
                .is_none_or(|response| response.require_current().is_ok())
            && super::ClockSample::current()
                .is_ok_and(|clock| clock.epoch_seconds() < self.expires_at)
    }
}
