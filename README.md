# Registro de um Diploma em Solidity
Repositório com códigos-fonte exemplo de registro de diploma em Solidity com tratamento de casos de borda e testes com Hardhat

Contrato DiplomaRegistry com casos de borda tratados:

```solidity
// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @custom:oz-upgrades-unsafe-allow constructor
import "@openzeppelin/contracts-upgradeable/
  proxy/utils/Initializable.sol";

interface IIESPermissioning {
    function isAuthorized(address ies)
        external view returns (bool);
    function getCNPJ(address ies)
        external view returns (string memory);
}

contract DiplomaRegistry is Initializable {
    struct DiplomaRecord {
        address  issuer;
        bytes32  diplomadoHash; // keccak256(CPF)
        string   courseCode;
        uint256  issuedAt;
        bool     revoked;
        string   revocationReason;
    }

    IIESPermissioning public permissioning;
    mapping(bytes32 => DiplomaRecord) private _d;

    event DiplomaRegistered(
        bytes32 indexed xmlHash,
        address indexed issuer,
        string  cnpj,
        uint256 issuedAt
    );
    event DiplomaRevoked(
        bytes32 indexed xmlHash,
        string reason
    );

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() { _disableInitializers(); }

    function initialize(address _perm)
        public initializer
    {
        permissioning = IIESPermissioning(_perm);
    }

    modifier onlyAuthorizedIES() {
        require(
            permissioning.isAuthorized(msg.sender),
            "IES nao autorizada"
        );
        _;
    }

    function registerDiploma(
        bytes32 xmlHash,
        bytes32 diplomadoHash,
        string calldata courseCode
    ) external onlyAuthorizedIES {
        // Caso de borda (i): impede registro duplicado
        require(
            _d[xmlHash].issuedAt == 0,
            "Hash ja registrado: verificar colisao"
        );
        _d[xmlHash] = DiplomaRecord({
            issuer:           msg.sender,
            diplomadoHash:    diplomadoHash,
            courseCode:       courseCode,
            issuedAt:         block.timestamp,
            revoked:          false,
            revocationReason: ""
        });
        emit DiplomaRegistered(
            xmlHash,
            msg.sender,
            permissioning.getCNPJ(msg.sender),
            block.timestamp
        );
    }

    function verifyDiploma(bytes32 xmlHash)
        external view
        returns (DiplomaRecord memory)
    {
        require(
            _d[xmlHash].issuedAt != 0,
            "Diploma nao encontrado"
        );
        return _d[xmlHash];
    }

    function revokeDiploma(
        bytes32 xmlHash,
        string calldata reason
    ) external onlyAuthorizedIES {
        require(
            _d[xmlHash].issuer == msg.sender,
            "Apenas a IES emissora pode revogar"
        );
        require(!_d[xmlHash].revoked, "Ja revogado");
        _d[xmlHash].revoked = true;
        _d[xmlHash].revocationReason = reason;
        emit DiplomaRevoked(xmlHash, reason);
    }
}
```

Trecho dos testes Hardhat para DiplomaRegistry:

```javascript
// test/DiplomaRegistry.test.js
const { expect } = require("chai");
const { ethers, upgrades } = require("hardhat");

describe("DiplomaRegistry", function () {
  let registry, permissioning, ies1, ies2, admin;
  const xmlHash = ethers.utils.id("diploma_xml_1");
  const cpfHash = ethers.utils.id("cpf_12345");

  beforeEach(async () => {
    [admin, ies1, ies2] = await ethers.getSigners();
    const Perm = await ethers.getContractFactory(
      "IESPermissioning");
    permissioning = await Perm.deploy(admin.address);
    await permissioning.addIES(
      ies1.address, "12.345.678/0001-99");

    const Reg = await ethers.getContractFactory(
      "DiplomaRegistry");
    registry = await upgrades.deployProxy(
      Reg, [permissioning.address]);
  });

  it("deve registrar diploma de IES autorizada",
  async () => {
    await registry.connect(ies1).registerDiploma(
      xmlHash, cpfHash, "12345");
    const rec = await registry.verifyDiploma(xmlHash);
    expect(rec.issuer).to.equal(ies1.address);
    expect(rec.revoked).to.be.false;
  });

  it("deve rejeitar IES nao autorizada", async () => {
    await expect(
      registry.connect(ies2).registerDiploma(
        xmlHash, cpfHash, "12345")
    ).to.be.revertedWith("IES nao autorizada");
  });

  it("deve rejeitar registro duplicado", async () => {
    await registry.connect(ies1).registerDiploma(
      xmlHash, cpfHash, "12345");
    await expect(
      registry.connect(ies1).registerDiploma(
        xmlHash, cpfHash, "12345")
    ).to.be.revertedWith("Hash ja registrado");
  });

  it("deve revogar apenas pela IES emissora",
  async () => {
    await registry.connect(ies1).registerDiploma(
      xmlHash, cpfHash, "12345");
    await expect(
      registry.connect(ies2).revokeDiploma(
        xmlHash, "fraude")
    ).to.be.revertedWith("Apenas a IES emissora");
  });
});
```
