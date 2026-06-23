import json

from click.testing import CliRunner

import openmythos.config as config_module
import openmythos.memory.knowledge_graph as kg_module
import openmythos.memory.rag as rag_module
from openmythos.cli import main


def test_cli_uses_openmythos_brand():
    result = CliRunner().invoke(main, ["--version"])
    assert result.exit_code == 0
    assert "OpenMythos" in result.output


def test_new_environment_variables_take_priority(monkeypatch, tmp_path):
    monkeypatch.setattr(config_module, "_USER_CFG", tmp_path / "new.yaml")
    monkeypatch.setattr(config_module, "_LEGACY_USER_CFG", tmp_path / "legacy.yaml")
    monkeypatch.setenv("SOCRATES_MODEL", "legacy-model")
    monkeypatch.setenv("OPENMYTHOS_MODEL", "openmythos-model")
    cfg = config_module.load_config()
    assert cfg.llm.model == "openmythos-model"


def test_legacy_config_is_read_but_default_output_moves(monkeypatch, tmp_path):
    legacy_config = tmp_path / "legacy.yaml"
    legacy_config.write_text(
        "llm:\n  model: legacy-model\noutput_dir: ~/.socrates-kit/output\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(config_module, "_USER_CFG", tmp_path / "missing.yaml")
    monkeypatch.setattr(config_module, "_LEGACY_USER_CFG", legacy_config)
    monkeypatch.delenv("OPENMYTHOS_MODEL", raising=False)
    monkeypatch.delenv("SOCRATES_MODEL", raising=False)
    cfg = config_module.load_config()
    assert cfg.llm.model == "legacy-model"
    assert cfg.output_dir == "~/.openmythos/output"


def test_legacy_rag_is_copied_to_new_location(monkeypatch, tmp_path):
    new_path = tmp_path / ".openmythos" / "rag.json"
    legacy_path = tmp_path / ".socrates-kit" / "rag.json"
    legacy_path.parent.mkdir(parents=True)
    legacy_path.write_text(
        json.dumps({"version": "1.0", "memories": [{"id": "legacy"}]}),
        encoding="utf-8",
    )
    monkeypatch.setattr(rag_module, "_RAG_PATH", new_path)
    monkeypatch.setattr(rag_module, "_LEGACY_RAG_PATH", legacy_path)
    store = rag_module.RAGStore(path=new_path)
    assert new_path.is_file()
    assert store.get_by_id("legacy") == {"id": "legacy"}


def test_legacy_knowledge_graph_is_copied(monkeypatch, tmp_path):
    new_path = tmp_path / ".openmythos" / "kg.json"
    legacy_path = tmp_path / ".socrates-kit" / "kg.json"
    legacy_path.parent.mkdir(parents=True)
    legacy_path.write_text(
        json.dumps({"version": "1.0", "nodes": [], "edges": []}),
        encoding="utf-8",
    )
    monkeypatch.setattr(kg_module, "_KG_PATH", new_path)
    monkeypatch.setattr(kg_module, "_LEGACY_KG_PATH", legacy_path)
    graph = kg_module.KnowledgeGraph(path=new_path)
    assert new_path.is_file()
    assert graph.node_count == 0
