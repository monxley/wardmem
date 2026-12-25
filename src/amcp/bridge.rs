use std::path::PathBuf;
use std::sync::Arc;

use rmcp::handler::server::router::tool::ToolRouter;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::{CallToolResult, ContentBlock, ServerCapabilities, ServerConfig};
use rmcp::{tool, tool_handler, tool_router, ErrorData as McpError, ServerHandler, ServiceExt};
use schemars::JsonSchema;
use serde::Deserialize;
use tokio::sync::Mutex;

use super::client::AmcpClient;
use super::constants::{OP_GET, OP_NOOP, OP_PROPOSE, OP_SEARCH};
use super::creds::validate_store_dir;
use super::messages::AmcpRequest;
use super::rng;
use crate::error::Error;

#[derive(Clone)]
pub struct BridgeServer {
    client: Arc<Mutex<AmcpClient>>,
    store: PathBuf,
    #[allow(dead_code)]
    tool_router: ToolRouter<Self>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct SearchArgs {
    query: String,
    limit: Option<usize>,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct GetArgs {
    id: String,
}

#[derive(Debug, Deserialize, JsonSchema)]
struct ProposeArgs {
    title: String,
    body: String,
    tags: Option<Vec<String>>,
}

impl BridgeServer {
    pub fn new(client: AmcpClient, store: PathBuf) -> Self {
        Self {
            client: Arc::new(Mutex::new(client)),
            store,
            tool_router: Self::tool_router(),
        }
    }
}

#[tool_router]
impl BridgeServer {
    #[tool(
        description = "Search memory over AMCP/1",
        annotations(read_only_hint = true)
    )]
    async fn memory_search(
        &self,
        Parameters(args): Parameters<SearchArgs>,
    ) -> Result<CallToolResult, McpError> {
        let mut req = AmcpRequest::new("spend");
        req.tool = Some(OP_SEARCH.to_string());
        req.query = Some(args.query);
        req.limit = args.limit;
        self.forward(req).await
    }

    #[tool(
        description = "Get a memory note over AMCP/1",
        annotations(read_only_hint = true)
    )]
    async fn memory_get(
        &self,
        Parameters(args): Parameters<GetArgs>,
    ) -> Result<CallToolResult, McpError> {
        let mut req = AmcpRequest::new("spend");
        req.tool = Some(OP_GET.to_string());
        req.id = Some(args.id);
        self.forward(req).await
    }

    #[tool(description = "Queue a propose_diode write over AMCP/1")]
    async fn memory_propose(
        &self,
        Parameters(args): Parameters<ProposeArgs>,
    ) -> Result<CallToolResult, McpError> {
        let mut req = AmcpRequest::new("spend");
        req.tool = Some(OP_PROPOSE.to_string());
        req.title = Some(args.title);
        req.body = Some(args.body);
        req.tags = args.tags.unwrap_or_default();
        req.idempotency_key = Some(rng::random_bytes::<16>().map_err(mcp_err)?.to_vec());
        self.forward(req).await
    }

    #[tool(description = "AMCP/1 NOOP spend", annotations(read_only_hint = true))]
    async fn memory_noop(&self) -> Result<CallToolResult, McpError> {
        let mut req = AmcpRequest::new("spend");
        req.tool = Some(OP_NOOP.to_string());
        self.forward(req).await
    }
}

impl BridgeServer {
    async fn forward(&self, req: AmcpRequest) -> Result<CallToolResult, McpError> {
        let mut client = self.client.lock().await;
        match client.spend_with_retry(&self.store, req, 3).await {
            Ok(resp) => Ok(CallToolResult::success(vec![ContentBlock::text(
                serde_json::to_string(&resp)
                    .unwrap_or_else(|_| "{\"status\":\"error\"}".to_string()),
            )])),
            Err(err) => Ok(CallToolResult::error(vec![ContentBlock::text(
                err.to_string(),
            )])),
        }
    }
}

#[tool_handler]
impl ServerHandler for BridgeServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_instructions("wardmem AMCP/1 local stdio bridge".to_string())
    }
}

fn mcp_err(err: Error) -> McpError {
    McpError::invalid_params(err.to_string(), None)
}

pub async fn serve_bridge(profile: &str, store: PathBuf) -> crate::Result<()> {
    validate_store_dir(&store)?;
    let mut client = AmcpClient::from_store(&store, profile)?;
    client
        .refresh_tokens(&store, super::constants::READ_QUOTA_PER_EPOCH)
        .await?;
    let server = BridgeServer::new(client, store);
    let service = server
        .serve(rmcp::transport::stdio())
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    service
        .waiting()
        .await
        .map_err(|err| Error::Message(err.to_string()))?;
    Ok(())
}
