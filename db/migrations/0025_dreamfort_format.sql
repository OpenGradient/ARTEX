-- DreamFort (OpenGradient) profiles: requests are HPKE-sealed to a TEE
-- enclave from the on-chain registry and routed through DreamFort's developer
-- relay. The idempotent schema supplies the DDL; this migration records the
-- feature version.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway','dreamfort'));
